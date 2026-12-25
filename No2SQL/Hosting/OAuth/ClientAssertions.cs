using System.Buffers.Text;
using System.Security.Cryptography;
using System.Text;
using System.Text.Json;
using Microsoft.Extensions.Logging;

namespace No2SQL.Hosting.OAuth;

/// <summary>
/// Client authentication at the token endpoint with a signed assertion (<c>private_key_jwt</c>, RFC 7523),
/// for metadata-document clients that declare it (release 1.2.1, threat model R33 to R39). A client whose
/// document declares it gets tokens only with an assertion that passes every rule here:
/// <list type="bullet">
/// <item><c>client_assertion_type</c> is exactly the JWT bearer type. A <c>client_id</c> sent with it equals
/// the assertion's <c>iss</c>, <c>iss</c> equals <c>sub</c>, and both are the client the presented code or
/// refresh token was issued to. The token endpoint asks for a check only when that code or token is a live
/// one, so nobody without one can make this server verify a signature, fetch a document or a key set, or
/// remember a <c>jti</c> (R34).</item>
/// <item>Asymmetric algorithms only: RS256/384/512, PS256/384/512, ES256/384/512. <c>none</c> and every
/// <c>HS*</c> are refused. The key is the one key of the client's <c>jwks_uri</c> document with the
/// assertion's <c>kid</c>; it is an RSA key of 2048 to 8192 bits or an EC key on the curve of the algorithm,
/// never <c>oct</c>, and never a key from the assertion's own header (R35).</item>
/// <item><c>aud</c> is one value: this server's token endpoint URL or its issuer, compared as strings (R36).</item>
/// <item><c>exp</c> is required, in the future and at most 5 minutes ahead, with 60 seconds allowed for a
/// client clock that runs ahead; <c>iat</c> and <c>nbf</c>, when present, are at most 60 seconds in the
/// future (R37).</item>
/// <item><c>jti</c> is required and is accepted once: it is remembered until <c>exp</c>, only after the
/// signature verified, in a cache of at most 10,000 entries that refuses new assertions when full (R38).</item>
/// <item>The key set is fetched under the rules of the metadata document itself (R8, R9), kept for at most
/// an hour, and a failure for 5 minutes. A <c>kid</c> the kept set does not have triggers one new fetch
/// per client per 5 minutes; a failed fetch never adds or keeps a key beyond its hour (R39).</item>
/// </list>
/// Every refusal gives the caller the same answer; the reason goes to the log, without the assertion, its
/// <c>kid</c> or any claim from it.
/// </summary>
internal sealed class ClientAssertionValidator
{
    public const string Method = "private_key_jwt";
    public const string AssertionType = "urn:ietf:params:oauth:client-assertion-type:jwt-bearer";

    /// <summary>The accepted signing algorithms, as published in the metadata.</summary>
    public static readonly string[] Algorithms = ["RS256", "RS384", "RS512", "PS256", "PS384", "PS512", "ES256", "ES384", "ES512"];

    public static readonly TimeSpan MaxLifetime = TimeSpan.FromMinutes(5);
    public static readonly TimeSpan MaxClockSkew = TimeSpan.FromSeconds(60);
    public static readonly TimeSpan KeySetCache = TimeSpan.FromHours(1);
    public static readonly TimeSpan KeySetFailureCache = TimeSpan.FromMinutes(5);
    public static readonly TimeSpan RefetchInterval = TimeSpan.FromMinutes(5);

    public const int MaxReplayEntries = 10_000;
    public const int MaxKeySets = 100;
    public const int MaxKeysPerSet = 50;
    public const int MaxIdLength = 256;
    public const int MinRsaBits = 2048;
    public const int MaxRsaBits = 8192;

    // NumericDate values outside these are not dates this server will work with (year 9999 is the upper end).
    private const double MaxNumericDate = 253402300799;

    private static readonly JsonDocumentOptions StrictJson = new() { AllowDuplicateProperties = false, MaxDepth = 8 };

    private readonly MetadataDocumentClients _documents;
    private readonly TimeProvider _clock;
    private readonly ILogger _log;
    private readonly string[] _audiences;

    private readonly Dictionary<string, (IReadOnlyList<ClientKey>? Keys, DateTimeOffset Until)> _keySets = new(StringComparer.Ordinal);
    private readonly Dictionary<string, Task<IReadOnlyList<ClientKey>?>> _fetching = new(StringComparer.Ordinal);
    private readonly Dictionary<string, DateTimeOffset> _refetched = new(StringComparer.Ordinal);
    private readonly Dictionary<string, DateTimeOffset> _seen = new(StringComparer.Ordinal);
    private readonly object _gate = new();

    public ClientAssertionValidator(MetadataDocumentClients documents, HttpAuthOptions auth, TimeProvider clock, ILogger<ClientAssertionValidator> log)
    {
        _documents = documents;
        _clock = clock;
        _log = log;
        _audiences = [auth.Issuer + OAuthServerEndpoints.TokenPath, auth.Issuer!];
    }

    /// <summary>
    /// Checks the client authentication of a token request. Returns the <c>client_id</c> the assertion proves,
    /// or null when it proves nothing; the reason is logged and is not for the caller of the endpoint.
    /// </summary>
    /// <param name="grantOwner">The client the presented code or refresh token was issued to. An assertion of any other client is refused before anything is fetched.</param>
    public async Task<string?> AuthenticateAsync(string? assertionType, string? assertion, string? clientIdParameter, string grantOwner, string clientIp, CancellationToken cancellationToken)
    {
        var (clientId, reason) = await CheckAsync(assertionType, assertion, clientIdParameter, grantOwner, cancellationToken);
        if (clientId is null)
        {
            _log.LogWarning("Client assertion from {ClientIp} refused: {Reason}.", clientIp, reason);
        }

        return clientId;
    }

    /// <summary>
    /// The <c>iss</c> an assertion states, unverified, or null when it cannot be read. Only for a registered
    /// (public) client that sent an assertion and no <c>client_id</c> (R40): there the value stands in for
    /// the parameter and proves as little as the parameter would.
    /// </summary>
    public static string? UnverifiedIssuer(string? assertion)
    {
        var parts = assertion?.Split('.');
        if (parts is not { Length: 3 } || parts[1].Length is 0 or > 4096 || parts[1].Length % 4 == 1
            || !parts[1].All(c => char.IsAsciiLetterOrDigit(c) || c is '-' or '_'))
        {
            return null;
        }

        try
        {
            using var payload = JsonDocument.Parse(Base64Url.DecodeFromChars(parts[1]), StrictJson);
            return payload.RootElement.ValueKind == JsonValueKind.Object
                && payload.RootElement.TryGetProperty("iss", out var issuer) && issuer.ValueKind == JsonValueKind.String
                && issuer.GetString() is { Length: > 0 and <= MaxIdLength } value
                ? value
                : null;
        }
        catch (Exception ex) when (ex is JsonException or FormatException)
        {
            return null;
        }
    }

    private async Task<(string? ClientId, string? Reason)> CheckAsync(string? assertionType, string? assertion, string? clientIdParameter, string grantOwner, CancellationToken cancellationToken)
    {
        if (!string.Equals(assertionType, AssertionType, StringComparison.Ordinal))
        {
            return (null, "client_assertion_type is missing or is not the JWT bearer type");
        }

        if (string.IsNullOrEmpty(assertion))
        {
            return (null, "client_assertion is missing");
        }

        if (ParsedAssertion.Parse(assertion, out var parseReason) is not { } jwt)
        {
            return (null, parseReason);
        }

        // Who it claims to be, to whom, and for how long. All of it is cheap, so it comes before any fetch.
        if (!string.Equals(jwt.Issuer, jwt.Subject, StringComparison.Ordinal))
        {
            return (null, "iss and sub differ");
        }

        if (clientIdParameter is not null && !string.Equals(clientIdParameter, jwt.Issuer, StringComparison.Ordinal))
        {
            return (null, "client_id is not the assertion's iss");
        }

        if (!_audiences.Contains(jwt.Audience, StringComparer.Ordinal))
        {
            return (null, "aud is neither this server's token endpoint nor its issuer");
        }

        var now = _clock.GetUtcNow();
        if (jwt.Expires <= now)
        {
            return (null, "the assertion has expired");
        }

        // A client whose clock runs ahead by up to the allowed skew may still say "5 minutes from now".
        if (jwt.Expires > now + MaxLifetime + MaxClockSkew)
        {
            return (null, "exp is more than 5 minutes ahead");
        }

        if (jwt.IssuedAt > now + MaxClockSkew || jwt.NotBefore > now + MaxClockSkew)
        {
            return (null, "iat or nbf is more than 60 seconds in the future");
        }

        // Only the client the code or refresh token was issued to can authenticate for it. This comes before
        // any fetch, so the document and the key set of no other client are asked for from here.
        if (!string.Equals(jwt.Issuer, grantOwner, StringComparison.Ordinal))
        {
            return (null, "the assertion is not from the client the code or refresh token was issued to");
        }

        // Whose keys count: only those the client's own metadata document points at.
        if (!MetadataDocumentClients.IsMetadataDocumentUrl(jwt.Issuer))
        {
            return (null, "the client is not a metadata-document client");
        }

        var client = await _documents.ResolveAsync(jwt.Issuer, cancellationToken);
        if (client is null)
        {
            return (null, "the client's metadata document cannot be used");
        }

        if (client.Keys is not { } keys)
        {
            return (null, $"the metadata document of {client.VerifiedHost} does not declare private_key_jwt");
        }

        if (keys.SigningAlgorithm is { } pinned && !string.Equals(pinned, jwt.Algorithm, StringComparison.Ordinal))
        {
            return (null, $"the assertion's alg is not the token_endpoint_auth_signing_alg in the metadata document of {client.VerifiedHost}");
        }

        var (key, keyReason) = await FindKeyAsync(client.ClientId, keys.JwksUri, jwt.KeyId);
        if (key is null)
        {
            return (null, $"{keyReason} (client {client.VerifiedHost})");
        }

        if (Verify(key, jwt) is { } verifyReason)
        {
            return (null, $"{verifyReason} (client {client.VerifiedHost})");
        }

        // Only now, with the signature verified, is the jti worth remembering.
        if (Remember(client.ClientId, jwt.TokenId, jwt.Expires) is { } replayReason)
        {
            return (null, $"{replayReason} (client {client.VerifiedHost})");
        }

        return (client.ClientId, null);
    }

    // ---- the key ----

    private async Task<(ClientKey? Key, string? Reason)> FindKeyAsync(string clientId, string jwksUri, string keyId)
    {
        var (keys, fromCache) = await KeySetAsync(jwksUri, refetch: false);
        var matches = keys?.Where(k => string.Equals(k.KeyId, keyId, StringComparison.Ordinal)).ToList();

        // The client may have rotated its keys since the set was kept. One new fetch per client per 5 minutes.
        if (keys is not null && matches!.Count == 0 && fromCache && MayRefetch(clientId))
        {
            (keys, _) = await KeySetAsync(jwksUri, refetch: true);
            matches = keys?.Where(k => string.Equals(k.KeyId, keyId, StringComparison.Ordinal)).ToList();
        }

        if (keys is null)
        {
            return (null, "the key set cannot be fetched or is not a JWK Set");
        }

        return matches!.Count switch
        {
            0 => (null, "the key set has no key with the assertion's kid"),
            1 => (matches[0], null),
            _ => (null, "the key set has more than one key with the assertion's kid"),
        };
    }

    private bool MayRefetch(string clientId)
    {
        lock (_gate)
        {
            var now = _clock.GetUtcNow();
            foreach (var stale in _refetched.Where(r => now - r.Value >= RefetchInterval).Select(r => r.Key).ToList())
            {
                _refetched.Remove(stale);
            }

            if (_refetched.ContainsKey(clientId) || _refetched.Count >= MaxKeySets)
            {
                return false;
            }

            _refetched[clientId] = now;
            return true;
        }
    }

    // The kept key set of a jwks_uri (null: a kept failure), or a fetch of it. Fetches of one URL are shared.
    private async Task<(IReadOnlyList<ClientKey>? Keys, bool FromCache)> KeySetAsync(string jwksUri, bool refetch)
    {
        Task<IReadOnlyList<ClientKey>?> task;
        lock (_gate)
        {
            if (!refetch && _keySets.TryGetValue(jwksUri, out var kept) && kept.Until > _clock.GetUtcNow())
            {
                return (kept.Keys, true);
            }

            if (!_fetching.TryGetValue(jwksUri, out task!))
            {
                // As in MetadataDocumentClients: a fetch that is already over has cleaned up after itself.
                task = FetchKeySetAsync(jwksUri);
                if (!task.IsCompleted)
                {
                    _fetching[jwksUri] = task;
                }
            }
        }

        // The fetch has its own 5 s limit and is not tied to one caller, so its answer is kept for the next.
        return (await task, false);
    }

    private async Task<IReadOnlyList<ClientKey>?> FetchKeySetAsync(string jwksUri)
    {
        IReadOnlyList<ClientKey>? keys = null;
        var keep = true;
        try
        {
            var fetched = await _documents.FetchKeySetAsync(jwksUri);
            keep = !fetched.Limited;   // a busy minute says nothing about the key set
            if (fetched.Body is not null)
            {
                keys = ClientKey.ParseSet(fetched.Body);
                if (keys is null)
                {
                    _log.LogWarning("Client key set from {Host} refused: not a JWK Set of at most {Max} keys.", new Uri(jwksUri).IdnHost, MaxKeysPerSet);
                }
            }

            return keys;
        }
        finally
        {
            lock (_gate)
            {
                _fetching.Remove(jwksUri);
                var now = _clock.GetUtcNow();
                foreach (var stale in _keySets.Where(k => k.Value.Until <= now).Select(k => k.Key).ToList())
                {
                    _keySets.Remove(stale);
                }

                // A failed fetch leaves a set that is still within its hour in place: it neither removes the
                // keys (anyone could cause that with an unknown kid during an outage) nor extends their hour.
                var keptIsGood = _keySets.TryGetValue(jwksUri, out var kept) && kept.Keys is not null;
                if (keep && (keys is not null || !keptIsGood))
                {
                    if (_keySets.Count >= MaxKeySets && !_keySets.ContainsKey(jwksUri))
                    {
                        _keySets.Remove(_keySets.MinBy(k => k.Value.Until).Key);
                    }

                    _keySets[jwksUri] = (keys, now + (keys is null ? KeySetFailureCache : KeySetCache));
                }
            }
        }
    }

    // ---- the signature ----

    // Null when the key may sign this assertion and the signature verifies; otherwise the reason.
    private static string? Verify(ClientKey key, ParsedAssertion jwt)
    {
        if (key.Use is not null && key.Use != "sig")
        {
            return "the key is not a signature key (use)";
        }

        if (key.Operations is not null && !key.Operations.Contains("verify", StringComparer.Ordinal))
        {
            return "the key is not for verifying (key_ops)";
        }

        if (key.Algorithm is not null && !string.Equals(key.Algorithm, jwt.Algorithm, StringComparison.Ordinal))
        {
            return "the key is for another algorithm than the assertion's alg";
        }

        var hash = jwt.Algorithm[2..] switch
        {
            "256" => HashAlgorithmName.SHA256,
            "384" => HashAlgorithmName.SHA384,
            _ => HashAlgorithmName.SHA512,
        };

        try
        {
            bool verified;
            if (jwt.Algorithm[0] is 'R' or 'P')
            {
                if (key.KeyType != "RSA" || key.Modulus is null || key.Exponent is null)
                {
                    return "the key is not an RSA public key, which the assertion's alg needs";
                }

                var bits = (key.Modulus.Length - 1) * 8 + (32 - int.LeadingZeroCount(key.Modulus[0]));
                var smallExponent = key.Exponent.Length == 1 && key.Exponent[0] < 3;
                if (bits is < MinRsaBits or > MaxRsaBits || key.Exponent.Length > 4 || smallExponent || (key.Exponent[^1] & 1) == 0)
                {
                    return "the RSA key is shorter than 2048 bits, longer than 8192, or has an unusual exponent";
                }

                using var rsa = RSA.Create();
                rsa.ImportParameters(new RSAParameters { Modulus = key.Modulus, Exponent = key.Exponent });
                verified = jwt.Signature.Length == key.Modulus.Length
                    && rsa.VerifyData(jwt.SigningInput, jwt.Signature, hash, jwt.Algorithm[0] == 'R' ? RSASignaturePadding.Pkcs1 : RSASignaturePadding.Pss);
            }
            else
            {
                var (curveName, curve, size) = jwt.Algorithm switch
                {
                    "ES256" => ("P-256", ECCurve.NamedCurves.nistP256, 32),
                    "ES384" => ("P-384", ECCurve.NamedCurves.nistP384, 48),
                    _ => ("P-521", ECCurve.NamedCurves.nistP521, 66),
                };

                if (key.KeyType != "EC" || key.Curve != curveName || key.X?.Length != size || key.Y?.Length != size)
                {
                    return "the key is not an EC public key on the curve the assertion's alg needs";
                }

                using var ecdsa = ECDsa.Create(new ECParameters { Curve = curve, Q = new ECPoint { X = key.X, Y = key.Y } });
                verified = jwt.Signature.Length == 2 * size
                    && ecdsa.VerifyData(jwt.SigningInput, jwt.Signature, hash, DSASignatureFormat.IeeeP1363FixedFieldConcatenation);
            }

            return verified ? null : "the signature does not verify";
        }
        catch (CryptographicException)
        {
            return "the key cannot be used";
        }
    }

    // ---- replay ----

    // Null when this jti of this client is new and is now remembered until the assertion expires.
    private string? Remember(string clientId, string tokenId, DateTimeOffset expires)
    {
        // A client_id has no line break (the URL rules refuse control characters), so the pair is unambiguous.
        var entry = Convert.ToBase64String(SHA256.HashData(Encoding.UTF8.GetBytes(clientId + "\n" + tokenId)));
        lock (_gate)
        {
            var now = _clock.GetUtcNow();
            foreach (var stale in _seen.Where(s => s.Value <= now).Select(s => s.Key).ToList())
            {
                _seen.Remove(stale);
            }

            if (_seen.ContainsKey(entry))
            {
                return "the assertion was used before (jti)";
            }

            if (_seen.Count >= MaxReplayEntries)
            {
                return "too many assertions are being remembered; try again in a few minutes";
            }

            _seen[entry] = expires;
            return null;
        }
    }

    // ---- parsing ----

    /// <summary>What a compact JWS says, unverified: only the fields this server looks at.</summary>
    private sealed record ParsedAssertion(
        string Algorithm, string KeyId, string Issuer, string Subject, string Audience,
        DateTimeOffset Expires, DateTimeOffset? IssuedAt, DateTimeOffset? NotBefore, string TokenId,
        byte[] SigningInput, byte[] Signature)
    {
        public static ParsedAssertion? Parse(string assertion, out string reason)
        {
            reason = "client_assertion is not a signed JWT";
            var parts = assertion.Split('.');
            if (parts.Length != 3 || parts.Any(part => !IsBase64Url(part)))
            {
                return null;   // also a JWE, which has five parts
            }

            try
            {
                var signature = Base64Url.DecodeFromChars(parts[2]);

                using var header = JsonDocument.Parse(Base64Url.DecodeFromChars(parts[0]), StrictJson);
                if (header.RootElement.ValueKind != JsonValueKind.Object)
                {
                    return null;
                }

                var algorithm = Text(header.RootElement, "alg", 16);
                if (algorithm is null || !Algorithms.Contains(algorithm, StringComparer.Ordinal))
                {
                    reason = "alg is not one of the asymmetric algorithms this server accepts";
                    return null;
                }

                if (header.RootElement.TryGetProperty("crit", out _))
                {
                    reason = "the assertion has a crit header";
                    return null;
                }

                var keyId = Text(header.RootElement, "kid", MaxIdLength);
                if (keyId is null)
                {
                    reason = "the assertion has no kid";
                    return null;
                }

                using var payload = JsonDocument.Parse(Base64Url.DecodeFromChars(parts[1]), StrictJson);
                var claims = payload.RootElement;
                if (claims.ValueKind != JsonValueKind.Object)
                {
                    return null;
                }

                var issuer = Text(claims, "iss", RedirectUriRules.MaxLength);
                var subject = Text(claims, "sub", RedirectUriRules.MaxLength);
                var tokenId = Text(claims, "jti", MaxIdLength);
                if (issuer is null || subject is null || tokenId is null)
                {
                    reason = "iss, sub or jti is missing";
                    return null;
                }

                // One audience: a string, or an array that holds exactly one string.
                string? audience = null;
                if (claims.TryGetProperty("aud", out var aud))
                {
                    audience = aud.ValueKind switch
                    {
                        JsonValueKind.String => aud.GetString(),
                        JsonValueKind.Array when aud.GetArrayLength() == 1 && aud[0].ValueKind == JsonValueKind.String => aud[0].GetString(),
                        _ => null,
                    };
                }

                if (string.IsNullOrEmpty(audience))
                {
                    reason = "aud is missing or is not one value";
                    return null;
                }

                if (!Date(claims, "exp", out var expires) || expires is null)
                {
                    reason = "exp is missing or is not a date";
                    return null;
                }

                if (!Date(claims, "iat", out var issuedAt) || !Date(claims, "nbf", out var notBefore))
                {
                    reason = "iat or nbf is not a date";
                    return null;
                }

                return new ParsedAssertion(algorithm, keyId, issuer, subject, audience, expires.Value, issuedAt, notBefore, tokenId,
                    Encoding.ASCII.GetBytes(parts[0] + "." + parts[1]), signature);
            }
            catch (Exception ex) when (ex is JsonException or FormatException)
            {
                return null;
            }
        }

        private static bool IsBase64Url(string part) =>
            part.Length > 0 && part.Length % 4 != 1 && part.All(c => char.IsAsciiLetterOrDigit(c) || c is '-' or '_');

        // A string member of 1 to max characters, or null.
        private static string? Text(JsonElement element, string name, int max) =>
            element.TryGetProperty(name, out var value) && value.ValueKind == JsonValueKind.String
            && value.GetString() is { Length: > 0 } text && text.Length <= max
                ? text
                : null;

        // A NumericDate member. False when it is there and is not a usable number; absent gives true and null.
        private static bool Date(JsonElement element, string name, out DateTimeOffset? date)
        {
            date = null;
            if (!element.TryGetProperty(name, out var value))
            {
                return true;
            }

            if (value.ValueKind != JsonValueKind.Number || !value.TryGetDouble(out var seconds) || !(seconds >= 0 && seconds <= MaxNumericDate))
            {
                return false;
            }

            date = DateTimeOffset.FromUnixTimeMilliseconds((long)(seconds * 1000));
            return true;
        }
    }

    /// <summary>
    /// One entry of a client's JWK Set: only public parameters are read. An entry of another kind (for
    /// example <c>oct</c>) is kept by its <c>kid</c> so that choosing it is refused, never used.
    /// </summary>
    private sealed record ClientKey(
        string KeyId, string KeyType, string? Use, string? Algorithm, IReadOnlyList<string>? Operations,
        byte[]? Modulus, byte[]? Exponent, string? Curve, byte[]? X, byte[]? Y)
    {
        public static IReadOnlyList<ClientKey>? ParseSet(byte[] body)
        {
            try
            {
                using var document = JsonDocument.Parse(body, StrictJson);
                if (document.RootElement.ValueKind != JsonValueKind.Object
                    || !document.RootElement.TryGetProperty("keys", out var entries) || entries.ValueKind != JsonValueKind.Array
                    || entries.GetArrayLength() > MaxKeysPerSet)
                {
                    return null;
                }

                var keys = new List<ClientKey>();
                foreach (var entry in entries.EnumerateArray())
                {
                    // An entry without a kid or a kty cannot be chosen by a kid, so it is not kept.
                    if (entry.ValueKind != JsonValueKind.Object || Member(entry, "kid") is not { Length: > 0 and <= MaxIdLength } keyId || Member(entry, "kty") is not { } keyType)
                    {
                        continue;
                    }

                    IReadOnlyList<string>? operations = null;
                    if (entry.TryGetProperty("key_ops", out var ops))
                    {
                        operations = ops.ValueKind == JsonValueKind.Array
                            ? [.. ops.EnumerateArray().Where(o => o.ValueKind == JsonValueKind.String).Select(o => o.GetString()!)]
                            : [];
                    }

                    keys.Add(new ClientKey(
                        keyId, keyType, Present(entry, "use"), Present(entry, "alg"), operations,
                        keyType == "RSA" ? Unsigned(Bytes(entry, "n")) : null,
                        keyType == "RSA" ? Unsigned(Bytes(entry, "e")) : null,
                        keyType == "EC" ? Member(entry, "crv") : null,
                        keyType == "EC" ? Bytes(entry, "x") : null,
                        keyType == "EC" ? Bytes(entry, "y") : null));
                }

                return keys;
            }
            catch (JsonException)
            {
                return null;
            }
        }

        private static string? Member(JsonElement entry, string name) =>
            entry.TryGetProperty(name, out var value) && value.ValueKind == JsonValueKind.String ? value.GetString() : null;

        // A member that restricts the key when it is there: one that is not a string restricts it to nothing.
        private static string? Present(JsonElement entry, string name) =>
            entry.TryGetProperty(name, out var value) ? (value.ValueKind == JsonValueKind.String ? value.GetString() : "") : null;

        private static byte[]? Bytes(JsonElement entry, string name)
        {
            if (Member(entry, name) is not { Length: > 0 } text || text.Length % 4 == 1 || !text.All(c => char.IsAsciiLetterOrDigit(c) || c is '-' or '_'))
            {
                return null;
            }

            try
            {
                return Base64Url.DecodeFromChars(text);
            }
            catch (FormatException)
            {
                return null;
            }
        }

        // Without leading zero bytes, so the length is the size of the number.
        private static byte[]? Unsigned(byte[]? value)
        {
            if (value is null)
            {
                return null;
            }

            var start = 0;
            while (start < value.Length - 1 && value[start] == 0)
            {
                start++;
            }

            return value.Length == 0 || value[start] == 0 ? null : value[start..];
        }
    }
}
