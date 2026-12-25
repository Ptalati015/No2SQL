using System.Net;
using System.Net.Http.Headers;
using System.Security.Cryptography;
using System.Text;
using System.Text.Json.Nodes;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.IdentityModel.Tokens;
using No2SQL.Hosting.OAuth;
using No2SQL.Tests.Infrastructure;

namespace No2SQL.Tests;

/// <summary>
/// Metadata-document clients that authenticate at the token endpoint with a signed assertion
/// (<c>private_key_jwt</c>; release 1.2.1, threat model R33 to R39). The client's document and key set are
/// answered by a stub in place of the network, as R32 allows for tests only; everything else is the real
/// server, driven through /authorize and /token.
/// </summary>
public sealed class ClientAssertionTests
{
    private const string ClientId = "https://client.example.com/oauth/metadata.json";
    private const string Redirect = "https://client.example.com/callback";
    private const string JwksUri = "https://keys.example.net/client/jwks.json";
    private const string TokenEndpoint = BuiltinAuthServer.PublicUrl + "/token";
    private const string AssertionType = "urn:ietf:params:oauth:client-assertion-type:jwt-bearer";

    private const string Failed = """{"error":"invalid_client","error_description":"Client authentication failed."}""";
    private const string InvalidGrant =
        """{"error":"invalid_grant","error_description":"The authorization code or refresh token is invalid, expired, used or was issued to another client."}""";

    // The client's keys, made once (an RSA key takes a moment). "Other" keys are the attacker's.
    private static readonly RSA Rsa = RSA.Create(2048);
    private static readonly RSA OtherRsa = RSA.Create(2048);
    private static readonly RSA SmallRsa = RSA.Create(1024);
    private static readonly ECDsa P256 = ECDsa.Create(ECCurve.NamedCurves.nistP256);
    private static readonly ECDsa OtherP256 = ECDsa.Create(ECCurve.NamedCurves.nistP256);
    private static readonly ECDsa P384 = ECDsa.Create(ECCurve.NamedCurves.nistP384);
    private static readonly ECDsa P521 = ECDsa.Create(ECCurve.NamedCurves.nistP521);

    private static CancellationToken Cancel => TestContext.Current.CancellationToken;

    private static string B64(byte[] bytes) => Base64UrlEncoder.Encode(bytes);

    private static string B64(string text) => Base64UrlEncoder.Encode(Encoding.UTF8.GetBytes(text));

    private static JsonObject Jwk(RSA key, string kid)
    {
        var p = key.ExportParameters(false);
        return new JsonObject { ["kty"] = "RSA", ["kid"] = kid, ["n"] = B64(p.Modulus!), ["e"] = B64(p.Exponent!) };
    }

    private static JsonObject Jwk(ECDsa key, string kid)
    {
        var p = key.ExportParameters(false);
        return new JsonObject { ["kty"] = "EC", ["kid"] = kid, ["crv"] = $"P-{(key.KeySize == 521 ? 521 : key.KeySize)}", ["x"] = B64(p.Q.X!), ["y"] = B64(p.Q.Y!) };
    }

    private static string KeySet(params JsonObject[] keys) => new JsonObject { ["keys"] = new JsonArray([.. keys]) }.ToJsonString();

    private static string DefaultKeySet() => KeySet(Jwk(Rsa, "rsa-1"), Jwk(P256, "ec-256"), Jwk(P384, "ec-384"), Jwk(P521, "ec-521"));

    private static string Document(string clientId = ClientId, string? jwksUri = JwksUri, Action<JsonObject>? change = null)
    {
        var document = new JsonObject
        {
            ["client_id"] = clientId,
            ["client_name"] = "Example client",
            ["redirect_uris"] = new JsonArray(new Uri(new Uri(clientId), "/callback").AbsoluteUri),
            ["token_endpoint_auth_method"] = "private_key_jwt",
        };
        if (jwksUri is not null)
        {
            document["jwks_uri"] = jwksUri;
        }

        change?.Invoke(document);
        return document.ToJsonString();
    }

    private static HttpResponseMessage Json(string body, string contentType = "application/json") => new(HttpStatusCode.OK)
    {
        Content = new StringContent(body, Encoding.UTF8, MediaTypeHeaderValue.Parse(contentType)),
    };

    /// <summary>What the client's hosts serve: its metadata document and its key set, each replaceable, with a count of the fetches.</summary>
    private sealed class ClientHosts
    {
        public Dictionary<string, Func<HttpResponseMessage>> Pages { get; } = new(StringComparer.Ordinal)
        {
            [ClientId] = () => Json(Document()),
            [JwksUri] = () => Json(DefaultKeySet()),
        };

        private readonly Dictionary<string, int> _fetches = new(StringComparer.Ordinal);

        public int Fetches(string url)
        {
            lock (_fetches)
            {
                return _fetches.GetValueOrDefault(url);
            }
        }

        public HttpResponseMessage Answer(HttpRequestMessage request)
        {
            var url = request.RequestUri!.AbsoluteUri;
            lock (_fetches)
            {
                _fetches[url] = _fetches.GetValueOrDefault(url) + 1;
            }

            return Pages.TryGetValue(url, out var page) ? page() : new HttpResponseMessage(HttpStatusCode.NotFound);
        }
    }

    private static BuiltinAuthServer ServerFor(ClientHosts hosts) =>
        new(services => services.AddSingleton<CimdHandlerFactory>(_ => new StubHandler(hosts.Answer)));

    /// <summary>The claims of a good assertion of the test client, issued now for one minute.</summary>
    private static JsonObject Claims(BuiltinAuthServer server, Action<JsonObject>? change = null, string clientId = ClientId)
    {
        var now = server.Clock.GetUtcNow().ToUnixTimeSeconds();
        var claims = new JsonObject
        {
            ["iss"] = clientId,
            ["sub"] = clientId,
            ["aud"] = TokenEndpoint,
            ["iat"] = now,
            ["exp"] = now + 60,
            ["jti"] = Guid.NewGuid().ToString("N"),
        };
        change?.Invoke(claims);
        return claims;
    }

    private static (object Key, string Kid) KeyFor(string alg) => alg switch
    {
        "ES256" => (P256, "ec-256"),
        "ES384" => (P384, "ec-384"),
        "ES512" => (P521, "ec-521"),
        _ => (Rsa, "rsa-1"),
    };

    /// <summary>A compact JWS with exactly this header and payload. With no key given, the client's own key for the algorithm signs.</summary>
    private static string Sign(JsonObject claims, string alg = "ES256", string? kid = "", object? key = null, Action<JsonObject>? header = null)
    {
        var (defaultKey, defaultKid) = KeyFor(alg);
        var head = new JsonObject { ["alg"] = alg, ["typ"] = "JWT" };
        if (kid is not null)
        {
            head["kid"] = kid == "" ? defaultKid : kid;
        }

        header?.Invoke(head);
        var input = B64(head.ToJsonString()) + "." + B64(claims.ToJsonString());
        var bytes = Encoding.ASCII.GetBytes(input);
        var hash = alg.EndsWith("384", StringComparison.Ordinal) ? HashAlgorithmName.SHA384 : alg.EndsWith("512", StringComparison.Ordinal) ? HashAlgorithmName.SHA512 : HashAlgorithmName.SHA256;
        var signature = (key ?? defaultKey) switch
        {
            RSA rsa => rsa.SignData(bytes, hash, alg.StartsWith("PS", StringComparison.Ordinal) ? RSASignaturePadding.Pss : RSASignaturePadding.Pkcs1),
            ECDsa ecdsa => ecdsa.SignData(bytes, hash),
            byte[] secret => HMACSHA256.HashData(secret, bytes),
            _ => throw new InvalidOperationException(),
        };
        return input + "." + B64(signature);
    }

    private static async Task<(HttpStatusCode Status, string Body)> TokenAsync(BuiltinAuthServer server, Dictionary<string, string?> fields, string ip = BuiltinAuthServer.DefaultClientIp)
    {
        using var response = await server.TokenRawAsync(fields, ip);
        Assert.Equal("no-store", response.Headers.CacheControl?.ToString());
        return (response.StatusCode, await response.Content.ReadAsStringAsync(Cancel));
    }

    private static Dictionary<string, string?> CodeFields(FlowResult flow, string? assertion, string? clientId = null, string? type = AssertionType) => new()
    {
        ["grant_type"] = "authorization_code",
        ["code"] = flow.Code,
        ["code_verifier"] = flow.Verifier,
        ["redirect_uri"] = flow.RedirectUri,
        ["resource"] = BuiltinAuthServer.McpUrl,
        ["client_id"] = clientId,
        ["client_assertion_type"] = type,
        ["client_assertion"] = assertion,
    };

    private static Dictionary<string, string?> RefreshFields(string refreshToken, string? assertion, string? clientId = null) => new()
    {
        ["grant_type"] = "refresh_token",
        ["refresh_token"] = refreshToken,
        ["client_id"] = clientId,
        ["client_assertion_type"] = assertion is null ? null : AssertionType,
        ["client_assertion"] = assertion,
    };

    private static Task<FlowResult> AuthorizeAsync(BuiltinAuthServer server, string clientId = ClientId) =>
        server.AuthorizeFullyAsync(clientId, new Uri(new Uri(clientId), "/callback").AbsoluteUri);

    /// <summary>The whole flow with a good assertion: the token response.</summary>
    private static async Task<JsonNode> SignInAsync(BuiltinAuthServer server, string alg = "ES256")
    {
        var flow = await AuthorizeAsync(server);
        var (status, body) = await TokenAsync(server, CodeFields(flow, Sign(Claims(server), alg)));
        Assert.True(status == HttpStatusCode.OK, body);
        return JsonNode.Parse(body)!;
    }

    private static string Refusal(BuiltinAuthServer server) =>
        Assert.Single(server.Logs.Lines, line => line.Contains("Client assertion from"));

    // ---- R33: the document ----

    [Fact]
    public async Task A_document_that_declares_private_key_jwt_with_a_jwks_uri_is_accepted_as_the_verified_host()
    {
        var hosts = new ClientHosts();
        using var server = ServerFor(hosts);

        using var authorize = await server.AuthorizeAsync(BuiltinAuthServer.AuthorizeParameters(ClientId, Redirect, BuiltinAuthServer.NewPkce().Challenge));
        var loginPage = await authorize.Content.ReadAsStringAsync(Cancel);
        using var login = await server.LoginAsync(loginPage, server.Password);
        var consentPage = await login.Content.ReadAsStringAsync(Cancel);

        Assert.Equal(HttpStatusCode.OK, authorize.StatusCode);
        Assert.Contains("If you approve, the authorization is sent to <strong>client.example.com</strong>.", consentPage);
        Assert.DoesNotContain("Unverified client", consentPage);
        Assert.Contains(server.Logs.Lines, line => line.Contains("Client metadata document from client.example.com accepted; the client signs in with private_key_jwt."));

        // The key set is not needed to show the pages; it is fetched when the client first authenticates.
        Assert.Equal(1, hosts.Fetches(ClientId));
        Assert.Equal(0, hosts.Fetches(JwksUri));
    }

    [Theory]
    [InlineData("no jwks_uri", "private_key_jwt without a jwks_uri")]
    [InlineData("jwks_uri is a number", "private_key_jwt without a jwks_uri")]
    [InlineData("keys in the document", "private_key_jwt with the keys inside the document (jwks) is not supported")]
    [InlineData("keys in the document and a jwks_uri", "private_key_jwt with the keys inside the document (jwks) is not supported")]
    [InlineData("http://keys.example.net/jwks.json", "the jwks_uri cannot be used (not https)")]
    [InlineData("https://10.0.0.5/jwks.json", "the jwks_uri cannot be used (the host is an IP address)")]
    [InlineData("https://169.254.169.254/latest/meta-data/", "the jwks_uri cannot be used (the host is an IP address)")]
    [InlineData("https://localhost/jwks.json", "the jwks_uri cannot be used (the host is not a public DNS name)")]
    [InlineData("https://keys.internal/jwks.json", "the jwks_uri cannot be used (the host is not a public DNS name)")]
    [InlineData("https://keys.example.net:8443/jwks.json", "the jwks_uri cannot be used (not on port 443)")]
    [InlineData("https://user:pw@keys.example.net/jwks.json", "the jwks_uri cannot be used (has user info or a fragment)")]
    [InlineData("https://keys.example.net/", "the jwks_uri cannot be used (the URL has no path)")]
    [InlineData("alg HS256", "token_endpoint_auth_signing_alg is not one of RS256, RS384, RS512, PS256, PS384, PS512, ES256, ES384, ES512")]
    [InlineData("alg none", "token_endpoint_auth_signing_alg is not one of RS256")]
    [InlineData("alg is a list", "token_endpoint_auth_signing_alg is not one of RS256")]
    public async Task A_private_key_jwt_document_without_usable_keys_is_refused_and_nothing_else_is_fetched(string flaw, string logged)
    {
        var hosts = new ClientHosts();
        hosts.Pages[ClientId] = () => Json(flaw switch
        {
            "no jwks_uri" => Document(jwksUri: null),
            "jwks_uri is a number" => Document(jwksUri: null, change: d => d["jwks_uri"] = 7),
            "keys in the document" => Document(jwksUri: null, change: d => d["jwks"] = JsonNode.Parse(DefaultKeySet())),
            "keys in the document and a jwks_uri" => Document(change: d => d["jwks"] = JsonNode.Parse(DefaultKeySet())),
            "alg HS256" => Document(change: d => d["token_endpoint_auth_signing_alg"] = "HS256"),
            "alg none" => Document(change: d => d["token_endpoint_auth_signing_alg"] = "none"),
            "alg is a list" => Document(change: d => d["token_endpoint_auth_signing_alg"] = new JsonArray("ES256")),
            _ => Document(jwksUri: flaw),
        });
        using var server = ServerFor(hosts);

        using var response = await server.AuthorizeAsync(BuiltinAuthServer.AuthorizeParameters(ClientId, Redirect, BuiltinAuthServer.NewPkce().Challenge));

        Assert.Equal(HttpStatusCode.BadRequest, response.StatusCode);
        Assert.Contains("This application is not registered with this No2SQL server.", await response.Content.ReadAsStringAsync(Cancel));
        Assert.Contains(server.Logs.Lines, line => line.Contains($"Client metadata document from client.example.com refused: {logged}"));
        Assert.Equal(1, hosts.Fetches(ClientId));
        Assert.Equal(0, hosts.Fetches(JwksUri));
    }

    // ---- R34: who gets tokens ----

    [Fact]
    public async Task A_private_key_jwt_client_gets_tokens_with_its_assertion_and_refreshes_with_another()
    {
        var hosts = new ClientHosts();
        using var server = ServerFor(hosts);

        var tokens = await SignInAsync(server);

        Assert.Equal(HttpStatusCode.OK, await server.McpStatusAsync((string)tokens["access_token"]!));
        Assert.Equal(ClientId, (string)BuiltinAuthServer.Decode((string)tokens["access_token"]!).Payload["client_id"]!);

        var (status, body) = await TokenAsync(server, RefreshFields((string)tokens["refresh_token"]!, Sign(Claims(server), "RS256")));
        Assert.True(status == HttpStatusCode.OK, body);
        Assert.Equal(HttpStatusCode.OK, await server.McpStatusAsync((string)JsonNode.Parse(body)!["access_token"]!));

        // The family is marked in refresh-tokens.json; the key set was fetched once and kept.
        var grant = JsonNode.Parse(File.ReadAllText(Path.Combine(server.DataDirectory, OAuthDataDirectory.GrantsFile)))!["grants"]!.AsArray().Single()!;
        Assert.Equal("private_key_jwt", (string)grant["client_auth"]!);
        Assert.Equal(1, hosts.Fetches(JwksUri));
        Assert.Equal(1, hosts.Fetches(ClientId));
        Assert.DoesNotContain(server.Logs.Lines, line => line.Contains("Client assertion from"));
    }

    [Theory]
    [InlineData("RS256")]
    [InlineData("RS384")]
    [InlineData("RS512")]
    [InlineData("PS256")]
    [InlineData("PS384")]
    [InlineData("PS512")]
    [InlineData("ES256")]
    [InlineData("ES384")]
    [InlineData("ES512")]
    public async Task Every_published_algorithm_is_accepted_with_a_key_of_its_kind(string alg)
    {
        using var server = ServerFor(new ClientHosts());

        var tokens = await SignInAsync(server, alg);

        Assert.Equal(HttpStatusCode.OK, await server.McpStatusAsync((string)tokens["access_token"]!));
        Assert.Contains(alg, ClientAssertionValidator.Algorithms);
        Assert.Equal(9, ClientAssertionValidator.Algorithms.Length);
    }

    [Fact]
    public async Task The_code_of_a_private_key_jwt_client_is_worth_nothing_without_its_assertion()
    {
        using var server = ServerFor(new ClientHosts());
        var flow = await AuthorizeAsync(server);

        // As a public client would send it: the client_id alone.
        var (status, body) = await TokenAsync(server, CodeFields(flow, assertion: null, clientId: ClientId, type: null));

        Assert.Equal(HttpStatusCode.BadRequest, status);
        Assert.Equal(InvalidGrant, body);

        // Presenting a code uses it up, as for every client (R19), so the stolen code cannot be tried again:
        // not even the client itself gets tokens for it now.
        Assert.Equal((HttpStatusCode.BadRequest, InvalidGrant), await TokenAsync(server, CodeFields(flow, Sign(Claims(server)))));
    }

    [Fact]
    public async Task The_refresh_token_of_a_private_key_jwt_client_is_refused_without_its_assertion_and_stays_valid()
    {
        using var server = ServerFor(new ClientHosts());
        var refreshToken = (string)(await SignInAsync(server))["refresh_token"]!;

        var (status, body) = await TokenAsync(server, RefreshFields(refreshToken, assertion: null, clientId: ClientId));

        Assert.Equal(HttpStatusCode.BadRequest, status);
        Assert.Equal(InvalidGrant, body);

        // Nothing was rotated or revoked: the client itself can still use the token.
        var (again, _) = await TokenAsync(server, RefreshFields(refreshToken, Sign(Claims(server))));
        Assert.Equal(HttpStatusCode.OK, again);
    }

    [Fact]
    public async Task A_refused_assertion_does_not_use_up_the_code()
    {
        using var server = ServerFor(new ClientHosts());
        var flow = await AuthorizeAsync(server);

        var (refused, body) = await TokenAsync(server, CodeFields(flow, Sign(Claims(server), key: OtherP256)));
        var (accepted, _) = await TokenAsync(server, CodeFields(flow, Sign(Claims(server))));

        Assert.Equal((HttpStatusCode.BadRequest, Failed), (refused, body));
        Assert.Equal(HttpStatusCode.OK, accepted);
    }

    [Fact]
    public async Task The_assertion_of_one_client_does_not_redeem_the_code_or_refresh_token_of_another()
    {
        const string otherClient = "https://other.example.org/oauth/metadata.json";
        const string otherKeys = "https://other.example.org/jwks.json";
        var hosts = new ClientHosts();
        hosts.Pages[otherClient] = () => Json(Document(otherClient, otherKeys));
        hosts.Pages[otherKeys] = () => Json(KeySet(Jwk(OtherP256, "ec-256")));
        using var server = ServerFor(hosts);
        string OthersAssertion() => Sign(Claims(server, clientId: otherClient), key: OtherP256);

        // The other client is a real one: its own flow works.
        var othersFlow = await AuthorizeAsync(server, otherClient);
        Assert.Equal(HttpStatusCode.OK, (await TokenAsync(server, CodeFields(othersFlow, OthersAssertion()))).Status);

        // Its assertion, valid as it is, is refused for this client's code, and the code stays good.
        var flow = await AuthorizeAsync(server);
        var (codeStatus, codeBody) = await TokenAsync(server, CodeFields(flow, OthersAssertion()));
        Assert.Equal((HttpStatusCode.BadRequest, Failed), (codeStatus, codeBody));
        Assert.Contains("refused: the assertion is not from the client the code or refresh token was issued to.", Refusal(server));
        var (ownStatus, ownBody) = await TokenAsync(server, CodeFields(flow, Sign(Claims(server))));
        Assert.True(ownStatus == HttpStatusCode.OK, ownBody);

        // The same for this client's refresh token.
        var refreshToken = (string)JsonNode.Parse(ownBody)!["refresh_token"]!;
        var (refreshStatus, refreshBody) = await TokenAsync(server, RefreshFields(refreshToken, OthersAssertion()));
        Assert.Equal((HttpStatusCode.BadRequest, Failed), (refreshStatus, refreshBody));
        Assert.Equal(HttpStatusCode.OK, (await TokenAsync(server, RefreshFields(refreshToken, Sign(Claims(server))))).Status);

        // Refused before anything was verified: the other client's jti values were not used up by the attempts.
        Assert.Equal(1, hosts.Fetches(otherKeys));
        Assert.Equal(2, server.Logs.Lines.Count(line => line.Contains("Client assertion from")));
    }

    [Fact]
    public async Task An_assertion_that_comes_without_a_live_code_or_refresh_token_is_never_looked_at()
    {
        const string unseen = "https://unseen.example.org/oauth/metadata.json";
        var hosts = new ClientHosts();
        hosts.Pages[unseen] = () => Json(Document(unseen, "https://unseen.example.org/jwks.json"));
        hosts.Pages["https://unseen.example.org/jwks.json"] = () => Json(KeySet(Jwk(OtherP256, "ec-256")));
        using var server = ServerFor(hosts);
        var unseenAssertion = Sign(Claims(server, clientId: unseen), key: OtherP256);
        var junk = new FlowResult(unseen, "https://unseen.example.org/callback", Base64UrlEncoder.Encode(RandomNumberGenerator.GetBytes(32)), BuiltinAuthServer.NewPkce().Verifier, "");

        // Anyone can send these. Neither makes the server fetch, verify or remember anything, and both are
        // answered like every unknown code or token, also without a client_id.
        var (codeStatus, codeBody) = await TokenAsync(server, CodeFields(junk, unseenAssertion));
        var (refreshStatus, refreshBody) = await TokenAsync(server, RefreshFields("no-such-token", unseenAssertion));

        Assert.Equal((HttpStatusCode.BadRequest, InvalidGrant), (codeStatus, codeBody));
        Assert.Equal((HttpStatusCode.BadRequest, InvalidGrant), (refreshStatus, refreshBody));
        Assert.Equal(0, hosts.Fetches(unseen));
        Assert.Equal(0, hosts.Fetches("https://unseen.example.org/jwks.json"));
        Assert.DoesNotContain(server.Logs.Lines, line => line.Contains("Client assertion from"));

        // A code past its 60 seconds is no live code either: the good assertion sent with it is not checked,
        // so its jti is not used up, and the same assertion is accepted with a new code.
        var flow = await AuthorizeAsync(server);
        var assertion = Sign(Claims(server, c => c["exp"] = server.Clock.GetUtcNow().ToUnixTimeSeconds() + 200));
        server.Clock.Advance(TimeSpan.FromSeconds(61));
        var (lateStatus, lateBody) = await TokenAsync(server, CodeFields(flow, assertion));
        Assert.Equal((HttpStatusCode.BadRequest, InvalidGrant), (lateStatus, lateBody));
        Assert.Equal(0, hosts.Fetches(JwksUri));

        var newFlow = await AuthorizeAsync(server);
        Assert.Equal(HttpStatusCode.OK, (await TokenAsync(server, CodeFields(newFlow, assertion))).Status);
    }

    [Fact]
    public async Task A_used_code_or_refresh_token_still_revokes_its_family_when_it_comes_with_an_assertion()
    {
        using var server = ServerFor(new ClientHosts());

        // The code a second time (R19).
        var flow = await AuthorizeAsync(server);
        var (_, firstBody) = await TokenAsync(server, CodeFields(flow, Sign(Claims(server))));
        var first = JsonNode.Parse(firstBody)!;
        Assert.Equal(HttpStatusCode.OK, await server.McpStatusAsync((string)first["access_token"]!));
        var withUsedCode = Sign(Claims(server));
        var (again, againBody) = await TokenAsync(server, CodeFields(flow, withUsedCode));
        Assert.Equal((HttpStatusCode.BadRequest, InvalidGrant), (again, againBody));
        Assert.Equal(HttpStatusCode.Unauthorized, await server.McpStatusAsync((string)first["access_token"]!));
        Assert.Equal((HttpStatusCode.BadRequest, InvalidGrant), await TokenAsync(server, RefreshFields((string)first["refresh_token"]!, Sign(Claims(server)))));

        // A refresh token a second time (R20).
        var old = (string)(await SignInAsync(server))["refresh_token"]!;
        var (_, rotatedBody) = await TokenAsync(server, RefreshFields(old, Sign(Claims(server))));
        var rotated = JsonNode.Parse(rotatedBody)!;
        var withUsedToken = Sign(Claims(server));
        var (reused, reusedBody) = await TokenAsync(server, RefreshFields(old, withUsedToken));
        Assert.Equal((HttpStatusCode.BadRequest, InvalidGrant), (reused, reusedBody));
        Assert.Equal(HttpStatusCode.Unauthorized, await server.McpStatusAsync((string)rotated["access_token"]!));
        Assert.Equal((HttpStatusCode.BadRequest, InvalidGrant), await TokenAsync(server, RefreshFields((string)rotated["refresh_token"]!, Sign(Claims(server)))));

        // A used code or token is not a live one: the assertions sent with them were not looked at, so
        // they are still good for a new code and its refresh token.
        Assert.DoesNotContain(server.Logs.Lines, line => line.Contains("Client assertion from"));
        var (fresh, freshBody) = await TokenAsync(server, CodeFields(await AuthorizeAsync(server), withUsedCode));
        Assert.True(fresh == HttpStatusCode.OK, freshBody);
        Assert.Equal(HttpStatusCode.OK, (await TokenAsync(server, RefreshFields((string)JsonNode.Parse(freshBody)!["refresh_token"]!, withUsedToken))).Status);
    }

    [Fact]
    public async Task A_family_whose_client_starts_to_authenticate_needs_the_assertion_from_then_on()
    {
        // The client was public when the owner approved it; later its document declares private_key_jwt.
        var hosts = new ClientHosts();
        hosts.Pages[ClientId] = () => Json(Document(jwksUri: null, change: d => d["token_endpoint_auth_method"] = "none"));
        using var server = ServerFor(hosts);
        var signedIn = await server.SignInAsync(ClientId, redirectUri: Redirect);
        string GrantsFile() => File.ReadAllText(Path.Combine(server.DataDirectory, OAuthDataDirectory.GrantsFile));
        Assert.DoesNotContain("client_auth", GrantsFile());

        hosts.Pages[ClientId] = () => Json(Document());
        server.Clock.Advance(TimeSpan.FromHours(1));

        var (status, body) = await TokenAsync(server, RefreshFields(signedIn.RefreshToken, Sign(Claims(server))));
        Assert.True(status == HttpStatusCode.OK, body);
        Assert.Contains("\"client_auth\":\"private_key_jwt\"", GrantsFile().Replace(" ", "", StringComparison.Ordinal));

        var refreshToken = (string)JsonNode.Parse(body)!["refresh_token"]!;
        var (withoutStatus, withoutBody) = await TokenAsync(server, RefreshFields(refreshToken, assertion: null, clientId: ClientId));
        Assert.Equal((HttpStatusCode.BadRequest, InvalidGrant), (withoutStatus, withoutBody));
        Assert.Equal(HttpStatusCode.OK, (await TokenAsync(server, RefreshFields(refreshToken, Sign(Claims(server))))).Status);
    }

    [Theory]
    [InlineData(ClientId, true)]
    [InlineData(null, true)]
    [InlineData("https://client.example.com/oauth/metadata.json/", false)]
    [InlineData("https://CLIENT.example.com/oauth/metadata.json", false)]
    [InlineData("https://other.example.org/oauth/metadata.json", false)]
    [InlineData("some-registered-client", false)]
    public async Task A_client_id_sent_with_an_assertion_must_be_the_assertions_iss(string? clientIdParameter, bool accepted)
    {
        using var server = ServerFor(new ClientHosts());
        var flow = await AuthorizeAsync(server);

        var (status, body) = await TokenAsync(server, CodeFields(flow, Sign(Claims(server)), clientIdParameter));

        Assert.Equal(accepted ? HttpStatusCode.OK : HttpStatusCode.BadRequest, status);
        if (!accepted)
        {
            Assert.Equal(Failed, body);
            Assert.Contains("refused: client_id is not the assertion's iss.", Refusal(server));
        }
    }

    [Fact]
    public async Task A_metadata_document_client_that_did_not_declare_private_key_jwt_cannot_authenticate_with_an_assertion()
    {
        // A public metadata-document client whose host also publishes keys.
        var hosts = new ClientHosts();
        hosts.Pages[ClientId] = () => Json(Document(jwksUri: null, change: d => d["token_endpoint_auth_method"] = "none"));
        using var server = ServerFor(hosts);

        var flow = await AuthorizeAsync(server);
        var (status, body) = await TokenAsync(server, CodeFields(flow, Sign(Claims(server))));
        Assert.Equal((HttpStatusCode.BadRequest, Failed), (status, body));
        Assert.Contains("refused: the metadata document of client.example.com does not declare private_key_jwt.", Refusal(server));

        // As the public client it is, it still gets its tokens, and no key set was ever asked for.
        Assert.Equal(HttpStatusCode.OK, (await TokenAsync(server, CodeFields(flow, assertion: null, clientId: ClientId, type: null))).Status);
        Assert.Equal(0, hosts.Fetches(JwksUri));
        Assert.DoesNotContain("client_auth", File.ReadAllText(Path.Combine(server.DataDirectory, OAuthDataDirectory.GrantsFile)));
    }

    [Fact]
    public async Task A_registration_that_asks_for_private_key_jwt_gives_the_public_client_it_was_before()
    {
        // The metadata offers private_key_jwt, so a client that registers (ChatGPT with "DCR") may ask for it.
        var hosts = new ClientHosts();
        using var server = ServerFor(hosts);
        var request = new JsonObject
        {
            ["client_name"] = "Registers and asks for keys",
            ["redirect_uris"] = new JsonArray("https://chatgpt.example/callback"),
            ["token_endpoint_auth_method"] = "private_key_jwt",
            ["token_endpoint_auth_signing_alg"] = "RS256",
            ["jwks_uri"] = JwksUri,
            ["jwks"] = JsonNode.Parse(DefaultKeySet()),
        };

        using var response = await server.RegisterRawAsync(request.ToJsonString());
        var registered = JsonNode.Parse(await response.Content.ReadAsStringAsync(Cancel))!.AsObject();

        // Registered, and the answer says what the client is here: a public client. Nothing of its keys is
        // kept or fetched (R7).
        Assert.Equal(HttpStatusCode.Created, response.StatusCode);
        Assert.Equal("none", (string)registered["token_endpoint_auth_method"]!);
        Assert.Equal(["client_id", "client_id_issued_at", "redirect_uris", "token_endpoint_auth_method", "grant_types", "response_types"], registered.Select(member => member.Key));
        var clientId = (string)registered["client_id"]!;
        Assert.Contains(server.Logs.Lines, line => line.Contains($"Client {clientId} asked for private_key_jwt; a registered client is a public client, and the answer says so."));
        Assert.DoesNotContain("jwks", File.ReadAllText(Path.Combine(server.DataDirectory, OAuthDataDirectory.ClientsFile)));

        // It signs in and refreshes exactly as a client that asked for none: unverified on the pages, no assertion.
        using var authorize = await server.AuthorizeAsync(BuiltinAuthServer.AuthorizeParameters(clientId, "https://chatgpt.example/callback", BuiltinAuthServer.NewPkce().Challenge));
        Assert.Contains("Unverified client", await authorize.Content.ReadAsStringAsync(Cancel));
        var signedIn = await server.SignInAsync(clientId, redirectUri: "https://chatgpt.example/callback");
        Assert.Equal(HttpStatusCode.OK, await server.McpStatusAsync(signedIn.AccessToken));
        Assert.Equal(HttpStatusCode.OK, (await server.RefreshAsync(signedIn.RefreshToken, clientId)).Status);

        Assert.Equal(0, hosts.Fetches(JwksUri));
        Assert.DoesNotContain("client_auth", File.ReadAllText(Path.Combine(server.DataDirectory, OAuthDataDirectory.GrantsFile)));
    }

    [Fact]
    public async Task A_registered_client_that_sends_an_assertion_anyway_is_handled_as_the_public_client_it_is()
    {
        var hosts = new ClientHosts();
        using var server = ServerFor(hosts);
        var clientId = await server.RegisterAsync();
        var other = await server.RegisterAsync();
        string Assertion(string? issuer = null) => Sign(Claims(server, clientId: issuer ?? clientId), "RS256");
        int Notes() => server.Logs.Lines.Count(line => line.Contains($"client {clientId} is a registered client, so its client assertion was not looked at."));

        // With its client_id and the right verifier it gets its tokens and refreshes; the assertion plays
        // no part, whatever it is.
        var flow = await server.AuthorizeFullyAsync(clientId);
        var (status, body) = await TokenAsync(server, CodeFields(flow, Assertion(), clientId));
        Assert.True(status == HttpStatusCode.OK, body);
        var (refreshed, refreshedBody) = await TokenAsync(server, RefreshFields((string)JsonNode.Parse(body)!["refresh_token"]!, Assertion(), clientId));
        Assert.True(refreshed == HttpStatusCode.OK, refreshedBody);
        var (junk, junkBody) = await TokenAsync(server, RefreshFields((string)JsonNode.Parse(refreshedBody)!["refresh_token"]!, "not-a-jwt", clientId));
        Assert.True(junk == HttpStatusCode.OK, junkBody);
        Assert.Equal(3, Notes());

        // A client that believes it authenticates may leave out client_id: the iss its assertion states
        // stands in for the parameter, for the code and for the refresh token.
        var byIssuer = await server.AuthorizeFullyAsync(clientId);
        var (issStatus, issBody) = await TokenAsync(server, CodeFields(byIssuer, Assertion()));
        Assert.True(issStatus == HttpStatusCode.OK, issBody);
        Assert.Equal(HttpStatusCode.OK, (await TokenAsync(server, RefreshFields((string)JsonNode.Parse(issBody)!["refresh_token"]!, Assertion()))).Status);

        // That iss is worth what the parameter is worth. Another client's does not fit the code (which is
        // used up, R19), and an assertion that states none leaves the request without a client.
        var othersIssuer = await server.AuthorizeFullyAsync(clientId);
        var (othersStatus, othersBody) = await TokenAsync(server, CodeFields(othersIssuer, Assertion(other)));
        Assert.Equal((HttpStatusCode.BadRequest, InvalidGrant), (othersStatus, othersBody));
        Assert.Equal((HttpStatusCode.BadRequest, InvalidGrant), await TokenAsync(server, CodeFields(othersIssuer, Assertion(), clientId)));

        var noIssuer = await server.AuthorizeFullyAsync(clientId);
        foreach (var unreadable in new[] { "not-a-jwt", Sign(Claims(server, c => c.Remove("iss"), clientId)), Sign(Claims(server, c => c["iss"] = new JsonArray(clientId), clientId)), "" })
        {
            var (missing, missingBody) = await TokenAsync(server, CodeFields(noIssuer, unreadable));
            Assert.Equal(HttpStatusCode.BadRequest, missing);
            Assert.Contains("\"invalid_request\"", missingBody);
        }

        Assert.Equal(HttpStatusCode.OK, (await TokenAsync(server, CodeFields(noIssuer, Assertion()))).Status);   // not used up by those

        // The PKCE verifier counts exactly as without the assertion (R19).
        var wrongVerifier = await server.AuthorizeFullyAsync(clientId);
        var (wrong, wrongBody) = await TokenAsync(server, CodeFields(wrongVerifier with { Verifier = BuiltinAuthServer.NewPkce().Verifier }, Assertion(), clientId));
        Assert.Equal((HttpStatusCode.BadRequest, InvalidGrant), (wrong, wrongBody));

        // Not looked at: nothing was verified, fetched or remembered, and the families are a public client's.
        Assert.DoesNotContain(server.Logs.Lines, line => line.Contains("Client assertion from"));
        Assert.Equal(0, hosts.Fetches(JwksUri) + hosts.Fetches(ClientId));
        Assert.DoesNotContain("client_auth", File.ReadAllText(Path.Combine(server.DataDirectory, OAuthDataDirectory.GrantsFile)));
    }

    [Theory]
    [InlineData("not-a-jwt")]
    [InlineData("a.b")]
    [InlineData("a.b.c.d")]
    [InlineData("eyJhbGciOiJFUzI1NiJ9..c2ln")]
    [InlineData("eyJhbGciOiJFUzI1NiJ9.bm90IGpzb24.c2ln")]                       // payload: not json
    [InlineData("eyJhbGciOiJFUzI1NiJ9.WyJpc3MiXQ.c2ln")]                         // payload: ["iss"]
    [InlineData("eyJhbGciOiJFUzI1NiJ9.eyJpc3MiOjd9.c2ln")]                       // {"iss":7}
    [InlineData("eyJhbGciOiJFUzI1NiJ9.eyJpc3MiOiIifQ.c2ln")]                     // {"iss":""}
    [InlineData("eyJhbGciOiJFUzI1NiJ9.eyJpc3MiOiJhIiwiaXNzIjoiYiJ9.c2ln")]       // {"iss":"a","iss":"b"}
    [InlineData("eyJhbGciOiJFUzI1NiJ9.eyJpc3MiOiJhIn0=.c2ln")]                   // padding
    [InlineData(null)]
    public void The_stated_issuer_of_an_assertion_that_cannot_be_read_is_nothing(string? assertion) =>
        Assert.Null(ClientAssertionValidator.UnverifiedIssuer(assertion));

    [Fact]
    public void The_stated_issuer_is_read_without_looking_at_the_header_or_the_signature()
    {
        Assert.Equal("a", ClientAssertionValidator.UnverifiedIssuer("eyJhbGciOiJFUzI1NiJ9.eyJpc3MiOiJhIn0.c2ln"));
        Assert.Equal("a", ClientAssertionValidator.UnverifiedIssuer("x.eyJpc3MiOiJhIn0.y"));
        Assert.Equal(new string('i', 256), ClientAssertionValidator.UnverifiedIssuer("x." + B64("{\"iss\":\"" + new string('i', 256) + "\"}") + ".y"));
        Assert.Null(ClientAssertionValidator.UnverifiedIssuer("x." + B64("{\"iss\":\"" + new string('i', 257) + "\"}") + ".y"));
    }

    [Fact]
    public async Task The_check_itself_refuses_a_client_that_is_not_a_metadata_document()
    {
        // The token endpoint does not ask for this check for a registered client; if it ever did, the
        // answer is no, before anything is fetched.
        var hosts = new ClientHosts();
        using var server = ServerFor(hosts);
        var registered = await server.RegisterAsync();
        var validator = server.Services.GetRequiredService<ClientAssertionValidator>();

        var proven = await validator.AuthenticateAsync(AssertionType, Sign(Claims(server, clientId: registered)), registered, registered, "203.0.113.10", Cancel);

        Assert.Null(proven);
        Assert.Contains("refused: the client is not a metadata-document client.", Refusal(server));
        Assert.Equal(0, hosts.Fetches(JwksUri) + hosts.Fetches(ClientId));
    }

    [Fact]
    public async Task A_public_metadata_document_client_gets_tokens_as_before_and_nothing_is_fetched_at_the_token_endpoint()
    {
        var hosts = new ClientHosts();
        hosts.Pages[ClientId] = () => Json(Document(jwksUri: null, change: d => d.Remove("token_endpoint_auth_method")));
        using var server = ServerFor(hosts);

        var signedIn = await server.SignInAsync(ClientId, redirectUri: Redirect);
        server.Clock.Advance(TimeSpan.FromHours(2));   // the kept document has expired by now
        var (status, _) = await server.RefreshAsync(signedIn.RefreshToken, ClientId);

        Assert.Equal(HttpStatusCode.OK, status);
        Assert.Equal(1, hosts.Fetches(ClientId));
        Assert.Equal(0, hosts.Fetches(JwksUri));
    }

    // ---- R34 to R38: every way an assertion can be wrong ----

    [Theory]
    // R34: the type, and who the assertion is about
    [InlineData("type missing", "client_assertion_type is missing or is not the JWT bearer type")]
    [InlineData("type saml", "client_assertion_type is missing or is not the JWT bearer type")]
    [InlineData("type in upper case", "client_assertion_type is missing or is not the JWT bearer type")]
    [InlineData("type with a space", "client_assertion_type is missing or is not the JWT bearer type")]
    [InlineData("assertion missing", "client_assertion is missing")]
    [InlineData("assertion empty", "client_assertion is missing")]
    [InlineData("sub is another client", "iss and sub differ")]
    [InlineData("sub missing", "iss, sub or jti is missing")]
    [InlineData("iss missing", "iss, sub or jti is missing")]
    [InlineData("iss is a list", "iss, sub or jti is missing")]
    [InlineData("iss and sub are another client", "the assertion is not from the client the code or refresh token was issued to")]
    // R35: the algorithm and the key
    [InlineData("not a JWT", "client_assertion is not a signed JWT")]
    [InlineData("two parts", "client_assertion is not a signed JWT")]
    [InlineData("five parts", "client_assertion is not a signed JWT")]
    [InlineData("padding", "client_assertion is not a signed JWT")]
    [InlineData("header is a list", "client_assertion is not a signed JWT")]
    [InlineData("claim twice", "client_assertion is not a signed JWT")]
    [InlineData("alg none", "client_assertion is not a signed JWT")]
    [InlineData("alg none with a signature", "alg is not one of the asymmetric algorithms this server accepts")]
    [InlineData("alg HS256 keyed with the public key", "alg is not one of the asymmetric algorithms this server accepts")]
    [InlineData("alg HS256 with an oct key in the set", "alg is not one of the asymmetric algorithms this server accepts")]
    [InlineData("alg ES256K", "alg is not one of the asymmetric algorithms this server accepts")]
    [InlineData("alg EdDSA", "alg is not one of the asymmetric algorithms this server accepts")]
    [InlineData("alg rs256", "alg is not one of the asymmetric algorithms this server accepts")]
    [InlineData("alg missing", "alg is not one of the asymmetric algorithms this server accepts")]
    [InlineData("crit header", "the assertion has a crit header")]
    [InlineData("kid missing", "the assertion has no kid")]
    [InlineData("kid is a number", "the assertion has no kid")]
    [InlineData("kid unknown", "the key set has no key with the assertion's kid")]
    [InlineData("own key in the jwk header", "the key set has no key with the assertion's kid")]
    [InlineData("kid twice in the set", "the key set has more than one key with the assertion's kid")]
    [InlineData("oct key chosen", "the key is not an RSA public key, which the assertion's alg needs")]
    [InlineData("RS256 with the EC key", "the key is not an RSA public key, which the assertion's alg needs")]
    [InlineData("ES256 with the RSA key", "the key is not an EC public key on the curve the assertion's alg needs")]
    [InlineData("ES256 with the P-384 key", "the key is not an EC public key on the curve the assertion's alg needs")]
    [InlineData("ES384 with the P-256 key", "the key is not an EC public key on the curve the assertion's alg needs")]
    [InlineData("point not on the curve", "the key cannot be used")]
    [InlineData("RSA key of 1024 bits", "the RSA key is shorter than 2048 bits")]
    [InlineData("RSA key with exponent 1", "the RSA key is shorter than 2048 bits, longer than 8192, or has an unusual exponent")]
    [InlineData("RSA key with an even exponent", "the RSA key is shorter than 2048 bits, longer than 8192, or has an unusual exponent")]
    [InlineData("key for encryption", "the key is not a signature key (use)")]
    [InlineData("key without verify", "the key is not for verifying (key_ops)")]
    [InlineData("key for another alg", "the key is for another algorithm than the assertion's alg")]
    [InlineData("signed by another key", "the signature does not verify")]
    [InlineData("claims changed after signing", "the signature does not verify")]
    [InlineData("PS256 signature for RS256", "the signature does not verify")]
    [InlineData("signature cut short", "the signature does not verify")]
    [InlineData("signature of half the length", "the signature does not verify")]
    [InlineData("signature in DER form", "the signature does not verify")]
    // R36: the audience
    [InlineData("aud missing", "aud is missing or is not one value")]
    [InlineData("aud is a number", "aud is missing or is not one value")]
    [InlineData("aud empty list", "aud is missing or is not one value")]
    [InlineData("aud two values", "aud is missing or is not one value")]
    [InlineData("aud is the MCP URL", "aud is neither this server's token endpoint nor its issuer")]
    [InlineData("aud is the issuer with a slash", "aud is neither this server's token endpoint nor its issuer")]
    [InlineData("aud in upper case", "aud is neither this server's token endpoint nor its issuer")]
    [InlineData("aud is another server", "aud is neither this server's token endpoint nor its issuer")]
    [InlineData("aud is the authorize endpoint", "aud is neither this server's token endpoint nor its issuer")]
    // R37: the times
    [InlineData("exp missing", "exp is missing or is not a date")]
    [InlineData("exp is text", "exp is missing or is not a date")]
    [InlineData("exp negative", "exp is missing or is not a date")]
    [InlineData("exp now", "the assertion has expired")]
    [InlineData("exp a second ago", "the assertion has expired")]
    [InlineData("exp in 361 seconds", "exp is more than 5 minutes ahead")]
    [InlineData("exp in a year", "exp is more than 5 minutes ahead")]
    [InlineData("iat in 61 seconds", "iat or nbf is more than 60 seconds in the future")]
    [InlineData("nbf in 61 seconds", "iat or nbf is more than 60 seconds in the future")]
    [InlineData("iat is text", "iat or nbf is not a date")]
    [InlineData("nbf is a list", "iat or nbf is not a date")]
    // R38: the jti
    [InlineData("jti missing", "iss, sub or jti is missing")]
    [InlineData("jti empty", "iss, sub or jti is missing")]
    [InlineData("jti is a number", "iss, sub or jti is missing")]
    [InlineData("jti of 257 characters", "iss, sub or jti is missing")]
    public async Task An_assertion_that_breaks_a_rule_is_refused_with_the_fixed_answer(string flaw, string logged)
    {
        const string otherClient = "https://other.example.org/oauth/metadata.json";
        var hosts = new ClientHosts();
        hosts.Pages[otherClient] = () => Json(Document(otherClient, "https://other.example.org/jwks.json"));
        hosts.Pages["https://other.example.org/jwks.json"] = () => Json(KeySet(Jwk(OtherP256, "attacker-key")));
        var publicHalf = Rsa.ExportParameters(false);
        var offCurve = Jwk(P256, "bad-point");
        offCurve["y"] = B64(new byte[32]);
        hosts.Pages[JwksUri] = () => Json(KeySet(
            Jwk(Rsa, "rsa-1"), Jwk(P256, "ec-256"), Jwk(P384, "ec-384"), Jwk(P521, "ec-521"),
            Jwk(P256, "twice"), Jwk(OtherP256, "twice"),
            new JsonObject { ["kty"] = "oct", ["kid"] = "oct-1", ["k"] = B64(publicHalf.Modulus!) },
            offCurve, Jwk(SmallRsa, "rsa-1024"),
            With(Jwk(Rsa, "rsa-e1"), k => k["e"] = B64(new byte[] { 1 })),
            With(Jwk(Rsa, "rsa-even"), k => k["e"] = B64(new byte[] { 1, 0, 0 })),
            With(Jwk(P256, "enc"), k => k["use"] = "enc"),
            With(Jwk(P256, "sign-only"), k => k["key_ops"] = new JsonArray("sign")),
            With(Jwk(P256, "es384-only"), k => k["alg"] = "ES384")));
        using var server = ServerFor(hosts);
        var flow = await AuthorizeAsync(server);
        var now = server.Clock.GetUtcNow().ToUnixTimeSeconds();

        string Good(Action<JsonObject> change) => Sign(Claims(server, change));
        var type = AssertionType;
        string? assertion = flaw switch
        {
            "type missing" or "type saml" or "type in upper case" or "type with a space" => Sign(Claims(server)),
            "assertion missing" => null,
            "assertion empty" => "",
            "sub is another client" => Good(c => c["sub"] = otherClient),
            "sub missing" => Good(c => c.Remove("sub")),
            "iss missing" => Good(c => c.Remove("iss")),
            "iss is a list" => Good(c => c["iss"] = new JsonArray(ClientId)),
            "iss and sub are another client" => Sign(Claims(server, clientId: otherClient)),
            "not a JWT" => "not-a-jwt",
            "two parts" => string.Join('.', Sign(Claims(server)).Split('.').Take(2)),
            "five parts" => Sign(Claims(server)) + ".AAAA.AAAA",
            "padding" => Sign(Claims(server)) + "==",
            "header is a list" => B64("[\"ES256\"]") + "." + B64(Claims(server).ToJsonString()) + ".AAAA",
            "claim twice" => SignRaw("""{"alg":"ES256","kid":"ec-256"}""", Claims(server).ToJsonString().TrimEnd('}') + $",\"iss\":\"{otherClient}\"}}"),
            "alg none" => B64("""{"alg":"none","kid":"ec-256"}""") + "." + B64(Claims(server).ToJsonString()) + ".",
            "alg none with a signature" => Sign(Claims(server), header: h => h["alg"] = "none"),
            "alg HS256 keyed with the public key" => Sign(Claims(server), "HS256", "rsa-1", publicHalf.Modulus),
            "alg HS256 with an oct key in the set" => Sign(Claims(server), "HS256", "oct-1", publicHalf.Modulus),
            "alg ES256K" => Sign(Claims(server), header: h => h["alg"] = "ES256K"),
            "alg EdDSA" => Sign(Claims(server), header: h => h["alg"] = "EdDSA"),
            "alg rs256" => Sign(Claims(server), "RS256", header: h => h["alg"] = "rs256"),
            "alg missing" => Sign(Claims(server), header: h => h.Remove("alg")),
            "crit header" => Sign(Claims(server), header: h => h["crit"] = new JsonArray("exp")),
            "kid missing" => Sign(Claims(server), kid: null),
            "kid is a number" => Sign(Claims(server), header: h => h["kid"] = 1),
            "kid unknown" => Sign(Claims(server), kid: "nobody"),
            "own key in the jwk header" => Sign(Claims(server), kid: "attacker-key", key: OtherP256, header: h =>
            {
                h["jwk"] = Jwk(OtherP256, "attacker-key");
                h["jku"] = "https://other.example.org/jwks.json";
            }),
            "kid twice in the set" => Sign(Claims(server), kid: "twice"),
            "oct key chosen" => Sign(Claims(server), "RS256", "oct-1"),
            "RS256 with the EC key" => Sign(Claims(server), "RS256", "ec-256"),
            "ES256 with the RSA key" => Sign(Claims(server), "ES256", "rsa-1"),
            "ES256 with the P-384 key" => Sign(Claims(server), "ES256", "ec-384"),
            "ES384 with the P-256 key" => Sign(Claims(server), "ES384", "ec-256"),
            "point not on the curve" => Sign(Claims(server), kid: "bad-point"),
            "RSA key of 1024 bits" => Sign(Claims(server), "RS256", "rsa-1024", SmallRsa),
            "RSA key with exponent 1" => Sign(Claims(server), "RS256", "rsa-e1"),
            "RSA key with an even exponent" => Sign(Claims(server), "PS256", "rsa-even"),
            "key for encryption" => Sign(Claims(server), kid: "enc"),
            "key without verify" => Sign(Claims(server), kid: "sign-only"),
            "key for another alg" => Sign(Claims(server), kid: "es384-only"),
            "signed by another key" => Sign(Claims(server), key: OtherP256),
            "claims changed after signing" => Tamper(Sign(Claims(server)), Claims(server, c => c["exp"] = now + 200)),
            "PS256 signature for RS256" => Sign(Claims(server), "PS256", header: h => h["alg"] = "RS256"),
            "signature cut short" => CutSignature(Sign(Claims(server)), bytes: 1),
            "signature of half the length" => CutSignature(Sign(Claims(server), "RS256"), bytes: 128),
            "signature in DER form" => SignDer(Claims(server)),
            "aud missing" => Good(c => c.Remove("aud")),
            "aud is a number" => Good(c => c["aud"] = 1),
            "aud empty list" => Good(c => c["aud"] = new JsonArray()),
            "aud two values" => Good(c => c["aud"] = new JsonArray(TokenEndpoint, "https://other.example.org/token")),
            "aud is the MCP URL" => Good(c => c["aud"] = BuiltinAuthServer.McpUrl),
            "aud is the issuer with a slash" => Good(c => c["aud"] = BuiltinAuthServer.PublicUrl + "/"),
            "aud in upper case" => Good(c => c["aud"] = TokenEndpoint.ToUpperInvariant()),
            "aud is another server" => Good(c => c["aud"] = "https://other.example.org/token"),
            "aud is the authorize endpoint" => Good(c => c["aud"] = BuiltinAuthServer.PublicUrl + "/authorize"),
            "exp missing" => Good(c => c.Remove("exp")),
            "exp is text" => Good(c => c["exp"] = (now + 60).ToString(System.Globalization.CultureInfo.InvariantCulture)),
            "exp negative" => Good(c => c["exp"] = -1),
            "exp now" => Good(c => c["exp"] = now),
            "exp a second ago" => Good(c => c["exp"] = now - 1),
            "exp in 361 seconds" => Good(c => c["exp"] = now + 361),
            "exp in a year" => Good(c => c["exp"] = now + 31_536_000),
            "iat in 61 seconds" => Good(c => c["iat"] = now + 61),
            "nbf in 61 seconds" => Good(c => c["nbf"] = now + 61),
            "iat is text" => Good(c => c["iat"] = "now"),
            "nbf is a list" => Good(c => c["nbf"] = new JsonArray(now)),
            "jti missing" => Good(c => c.Remove("jti")),
            "jti empty" => Good(c => c["jti"] = ""),
            "jti is a number" => Good(c => c["jti"] = 7),
            "jti of 257 characters" => Good(c => c["jti"] = new string('j', 257)),
            _ => throw new ArgumentOutOfRangeException(nameof(flaw), flaw, null),
        };
        type = flaw switch
        {
            "type missing" => null,
            "type saml" => "urn:ietf:params:oauth:client-assertion-type:saml2-bearer",
            "type in upper case" => AssertionType.ToUpperInvariant(),
            "type with a space" => AssertionType + " ",
            _ => AssertionType,
        };

        var (status, body) = await TokenAsync(server, CodeFields(flow, assertion, type: type));

        Assert.Equal(HttpStatusCode.BadRequest, status);
        Assert.Equal(Failed, body);
        var line = Refusal(server);
        Assert.True(line.StartsWith($"Warning {typeof(ClientAssertionValidator).FullName}: Client assertion from 203.0.113.10 refused: {logged}", StringComparison.Ordinal), line);
        foreach (var part in (assertion ?? "").Split('.').Where(part => part.Length > 20))
        {
            Assert.DoesNotContain(server.Logs.Lines, l => l.Contains(part));
        }

        // No other client's document or keys were asked for on the way.
        Assert.Equal(0, hosts.Fetches(otherClient));
        Assert.Equal(0, hosts.Fetches("https://other.example.org/jwks.json"));

        // The same request with a good assertion gets tokens: nothing else was wrong, and the code is intact.
        var (good, goodBody) = await TokenAsync(server, CodeFields(flow, Sign(Claims(server))));
        Assert.True(good == HttpStatusCode.OK, goodBody);
    }

    private static JsonObject With(JsonObject key, Action<JsonObject> change)
    {
        change(key);
        return key;
    }

    private static string SignRaw(string header, string payload)
    {
        var input = B64(header) + "." + B64(payload);
        return input + "." + B64(P256.SignData(Encoding.ASCII.GetBytes(input), HashAlgorithmName.SHA256));
    }

    private static string Tamper(string jwt, JsonObject otherClaims)
    {
        var parts = jwt.Split('.');
        return parts[0] + "." + B64(otherClaims.ToJsonString()) + "." + parts[2];
    }

    private static string CutSignature(string jwt, int bytes)
    {
        var parts = jwt.Split('.');
        return parts[0] + "." + parts[1] + "." + B64(Base64UrlEncoder.DecodeBytes(parts[2])[..^bytes]);
    }

    private static string SignDer(JsonObject claims)
    {
        var input = B64("""{"alg":"ES256","kid":"ec-256"}""") + "." + B64(claims.ToJsonString());
        return input + "." + B64(P256.SignData(Encoding.ASCII.GetBytes(input), HashAlgorithmName.SHA256, DSASignatureFormat.Rfc3279DerSequence));
    }

    [Theory]
    [InlineData("the token endpoint")]
    [InlineData("the issuer")]
    [InlineData("a list of one")]
    [InlineData("exp in exactly 5 minutes")]
    [InlineData("exp in 5 minutes and the 60 seconds allowed for the client's clock")]
    [InlineData("iat and nbf 60 seconds ahead")]
    [InlineData("no iat and no nbf")]
    [InlineData("exp with a fraction")]
    [InlineData("jti of 256 characters")]
    [InlineData("an unknown claim and header")]
    public async Task What_the_rules_allow_is_accepted(string variant)
    {
        using var server = ServerFor(new ClientHosts());
        var flow = await AuthorizeAsync(server);
        var now = server.Clock.GetUtcNow().ToUnixTimeSeconds();
        var claims = Claims(server, c =>
        {
            switch (variant)
            {
                case "the issuer": c["aud"] = BuiltinAuthServer.PublicUrl; break;
                case "a list of one": c["aud"] = new JsonArray(TokenEndpoint); break;
                case "exp in exactly 5 minutes": c["exp"] = now + 300; break;
                case "exp in 5 minutes and the 60 seconds allowed for the client's clock": c["exp"] = now + 360; break;
                case "iat and nbf 60 seconds ahead": c["iat"] = now + 60; c["nbf"] = now + 60; break;
                case "no iat and no nbf": c.Remove("iat"); break;
                case "exp with a fraction": c["exp"] = now + 59.5; break;
                case "jti of 256 characters": c["jti"] = new string('j', 256); break;
                case "an unknown claim and header": c["custom"] = new JsonObject { ["a"] = 1 }; break;
            }
        });

        var (status, body) = await TokenAsync(server, CodeFields(flow, Sign(claims, header: h => h["x-custom"] = "y")));

        Assert.True(status == HttpStatusCode.OK, body);
    }

    [Fact]
    public async Task The_document_can_pin_the_algorithm_and_then_no_other_is_accepted()
    {
        var hosts = new ClientHosts();
        hosts.Pages[ClientId] = () => Json(Document(change: d => d["token_endpoint_auth_signing_alg"] = "ES256"));
        using var server = ServerFor(hosts);
        var flow = await AuthorizeAsync(server);

        var (refused, body) = await TokenAsync(server, CodeFields(flow, Sign(Claims(server), "RS256")));
        var (accepted, _) = await TokenAsync(server, CodeFields(flow, Sign(Claims(server), "ES256")));

        Assert.Equal((HttpStatusCode.BadRequest, Failed), (refused, body));
        Assert.Contains("refused: the assertion's alg is not the token_endpoint_auth_signing_alg in the metadata document of client.example.com.", Refusal(server));
        Assert.Equal(HttpStatusCode.OK, accepted);
    }

    // ---- R38: replay ----

    [Fact]
    public async Task An_assertion_is_accepted_once()
    {
        using var server = ServerFor(new ClientHosts());
        var refreshToken = (string)(await SignInAsync(server))["refresh_token"]!;
        var assertion = Sign(Claims(server));

        var (first, firstBody) = await TokenAsync(server, RefreshFields(refreshToken, assertion));
        var rotated = (string)JsonNode.Parse(firstBody)!["refresh_token"]!;
        var (second, secondBody) = await TokenAsync(server, RefreshFields(rotated, assertion));

        Assert.Equal(HttpStatusCode.OK, first);
        Assert.Equal((HttpStatusCode.BadRequest, Failed), (second, secondBody));
        Assert.Contains("refused: the assertion was used before (jti) (client client.example.com).", Refusal(server));

        // The refresh token was not touched by the replay, and a new assertion with the same jti is a replay too.
        var jti = (string)BuiltinAuthServer.Decode(assertion).Payload["jti"]!;
        Assert.Equal((HttpStatusCode.BadRequest, Failed), await TokenAsync(server, RefreshFields(rotated, Sign(Claims(server, c => c["jti"] = jti)))));
        Assert.Equal(HttpStatusCode.OK, (await TokenAsync(server, RefreshFields(rotated, Sign(Claims(server))))).Status);
    }

    [Fact]
    public async Task A_jti_is_remembered_only_after_the_signature_verified_and_per_client()
    {
        const string otherClient = "https://other.example.org/oauth/metadata.json";
        var hosts = new ClientHosts();
        hosts.Pages[otherClient] = () => Json(Document(otherClient, "https://other.example.org/jwks.json"));
        hosts.Pages["https://other.example.org/jwks.json"] = () => Json(KeySet(Jwk(OtherP256, "ec-256")));
        using var server = ServerFor(hosts);
        var validator = server.Services.GetRequiredService<ClientAssertionValidator>();
        Task<string?> CheckAsync(string assertion, string owner = ClientId) => validator.AuthenticateAsync(AssertionType, assertion, null, owner, "203.0.113.10", Cancel);

        // Someone without the key sends the jti first: it must not be used up for the client.
        Assert.Null(await CheckAsync(Sign(Claims(server, c => c["jti"] = "shared-jti"), key: OtherP256)));
        Assert.Equal(ClientId, await CheckAsync(Sign(Claims(server, c => c["jti"] = "shared-jti"))));

        // Another client may use the same jti; each of them only once.
        Assert.Equal(otherClient, await CheckAsync(Sign(Claims(server, c => c["jti"] = "shared-jti", otherClient), key: OtherP256), otherClient));
        Assert.Null(await CheckAsync(Sign(Claims(server, c => c["jti"] = "shared-jti"))));
        Assert.Null(await CheckAsync(Sign(Claims(server, c => c["jti"] = "shared-jti", otherClient), key: OtherP256), otherClient));
    }

    [Fact]
    public async Task The_replay_cache_is_bounded_refuses_when_full_and_forgets_an_assertion_when_it_expires()
    {
        using var server = ServerFor(new ClientHosts());
        var validator = server.Services.GetRequiredService<ClientAssertionValidator>();
        Task<string?> CheckAsync(string assertion) => validator.AuthenticateAsync(AssertionType, assertion, null, ClientId, "203.0.113.10", Cancel);
        var now = server.Clock.GetUtcNow().ToUnixTimeSeconds();

        for (var i = 0; i < ClientAssertionValidator.MaxReplayEntries; i++)
        {
            Assert.Equal(ClientId, await CheckAsync(Sign(Claims(server, c => c["exp"] = now + 120))));
        }

        // Full: a good assertion is refused rather than accepted without being remembered.
        Assert.Null(await CheckAsync(Sign(Claims(server))));
        Assert.Contains(server.Logs.Lines, line => line.Contains("refused: too many assertions are being remembered; try again in a few minutes (client client.example.com)."));

        // When the remembered assertions have expired, there is room again.
        server.Clock.Advance(TimeSpan.FromSeconds(119));
        Assert.Null(await CheckAsync(Sign(Claims(server))));
        server.Clock.Advance(TimeSpan.FromSeconds(1));
        Assert.Equal(ClientId, await CheckAsync(Sign(Claims(server))));
    }

    // ---- R39: the key set ----

    [Fact]
    public async Task The_key_set_is_kept_for_an_hour_and_then_fetched_again()
    {
        var hosts = new ClientHosts();
        using var server = ServerFor(hosts);
        var refreshToken = (string)(await SignInAsync(server))["refresh_token"]!;
        async Task RefreshAsync()
        {
            var (status, body) = await TokenAsync(server, RefreshFields(refreshToken, Sign(Claims(server))));
            Assert.True(status == HttpStatusCode.OK, body);
            refreshToken = (string)JsonNode.Parse(body)!["refresh_token"]!;
        }

        server.Clock.Advance(TimeSpan.FromMinutes(59));
        await RefreshAsync();
        Assert.Equal(1, hosts.Fetches(JwksUri));

        server.Clock.Advance(TimeSpan.FromMinutes(1));
        await RefreshAsync();
        Assert.Equal(2, hosts.Fetches(JwksUri));
        Assert.Equal(2, hosts.Fetches(ClientId));   // the document is kept for an hour as well
    }

    [Fact]
    public async Task The_key_set_request_is_a_plain_GET_for_a_key_set_and_sends_nothing_of_the_owner()
    {
        HttpRequestMessage? seen = null;
        var hosts = new ClientHosts();
        using var server = new BuiltinAuthServer(services => services.AddSingleton<CimdHandlerFactory>(_ => new StubHandler(request =>
        {
            if (request.RequestUri!.AbsoluteUri == JwksUri)
            {
                seen = request;
            }

            return hosts.Answer(request);
        })));

        await SignInAsync(server);

        Assert.Equal(HttpMethod.Get, seen!.Method);
        Assert.Equal(["application/json", "application/jwk-set+json"], seen.Headers.Accept.Select(a => a.MediaType));
        Assert.Null(seen.Content);
        Assert.False(seen.Headers.Contains("Cookie"));
        Assert.False(seen.Headers.Contains("Authorization"));
    }

    [Theory]
    [InlineData("status 500", "HTTP 500")]
    [InlineData("status 302", "HTTP 302")]
    [InlineData("status 404", "HTTP 404")]
    [InlineData("text/html", "the response is not application/json or application/jwk-set+json")]
    [InlineData("100 KiB", "the document is larger than 64 KiB")]
    [InlineData("not JSON", "not a JWK Set of at most 50 keys")]
    [InlineData("no keys member", "not a JWK Set of at most 50 keys")]
    [InlineData("keys is an object", "not a JWK Set of at most 50 keys")]
    [InlineData("51 keys", "not a JWK Set of at most 50 keys")]
    public async Task A_key_set_that_cannot_be_fetched_or_read_fails_closed_and_is_not_asked_for_again_for_5_minutes(string flaw, string logged)
    {
        var hosts = new ClientHosts();
        var broken = true;
        hosts.Pages[JwksUri] = () => !broken ? Json(DefaultKeySet()) : flaw switch
        {
            "status 500" => new HttpResponseMessage(HttpStatusCode.InternalServerError),
            "status 404" => new HttpResponseMessage(HttpStatusCode.NotFound),
            "status 302" => new HttpResponseMessage(HttpStatusCode.Found) { Headers = { Location = new Uri("https://keys.example.net/elsewhere.json") } },
            "text/html" => Json(DefaultKeySet(), "text/html"),
            "100 KiB" => Json(KeySet([.. Enumerable.Range(0, 300).Select(i => Jwk(Rsa, "k" + i))])),
            "not JSON" => Json("{\"keys\":["),
            "no keys member" => Json("{}"),
            "keys is an object" => Json("{\"keys\":{}}"),
            _ => Json(KeySet([.. Enumerable.Range(0, 51).Select(i => Jwk(P256, "k" + i))])),
        };
        using var server = ServerFor(hosts);
        var flow = await AuthorizeAsync(server);

        var (status, body) = await TokenAsync(server, CodeFields(flow, Sign(Claims(server))));

        Assert.Equal((HttpStatusCode.BadRequest, Failed), (status, body));
        Assert.Contains(server.Logs.Lines, line => line.Contains("Client key set from keys.example.net refused: " + logged));
        Assert.Contains("refused: the key set cannot be fetched or is not a JWK Set (client client.example.com).", Refusal(server));
        Assert.Equal(1, hosts.Fetches(JwksUri));
        Assert.Equal(0, hosts.Fetches("https://keys.example.net/elsewhere.json"));
        Assert.Equal(HttpStatusCode.BadRequest, (await TokenAsync(server, CodeFields(flow, Sign(Claims(server))))).Status);   // at once: still no second fetch
        Assert.Equal(1, hosts.Fetches(JwksUri));

        // Repaired at once, but the failure is kept for 5 minutes: no second fetch, no tokens. (Each attempt
        // has a new code: the one before is past its 60 seconds, and an assertion is only looked at for a live one.)
        broken = false;
        server.Clock.Advance(TimeSpan.FromSeconds(299));
        var secondFlow = await AuthorizeAsync(server);
        Assert.Equal((HttpStatusCode.BadRequest, Failed), await TokenAsync(server, CodeFields(secondFlow, Sign(Claims(server)))));
        Assert.Equal(1, hosts.Fetches(JwksUri));
        Assert.Equal(3, server.Logs.Lines.Count(line => line.Contains("refused: the key set cannot be fetched or is not a JWK Set (client client.example.com).")));

        server.Clock.Advance(TimeSpan.FromSeconds(1));
        Assert.Equal(HttpStatusCode.OK, (await TokenAsync(server, CodeFields(secondFlow, Sign(Claims(server))))).Status);
        Assert.Equal(2, hosts.Fetches(JwksUri));
    }

    [Fact]
    public async Task A_key_set_served_as_a_JWK_Set_media_type_is_accepted()
    {
        var hosts = new ClientHosts();
        hosts.Pages[JwksUri] = () => Json(DefaultKeySet(), "application/jwk-set+json");
        using var server = ServerFor(hosts);

        await SignInAsync(server);
    }

    [Fact]
    public async Task An_unknown_kid_fetches_the_key_set_again_once_per_client_in_5_minutes()
    {
        var hosts = new ClientHosts();
        var served = KeySet(Jwk(P256, "ec-256"));
        hosts.Pages[JwksUri] = () => Json(served);
        using var server = ServerFor(hosts);
        var refreshToken = (string)(await SignInAsync(server))["refresh_token"]!;
        Assert.Equal(1, hosts.Fetches(JwksUri));

        async Task<HttpStatusCode> RefreshAsync(string kid, ECDsa key)
        {
            var (status, body) = await TokenAsync(server, RefreshFields(refreshToken, Sign(Claims(server), kid: kid, key: key)));
            if (status == HttpStatusCode.OK)
            {
                refreshToken = (string)JsonNode.Parse(body)!["refresh_token"]!;
            }
            else
            {
                Assert.Equal(Failed, body);
            }

            return status;
        }

        // A kid the kept set does not have: one new fetch, which does not have it either.
        Assert.Equal(HttpStatusCode.BadRequest, await RefreshAsync("ec-new", OtherP256));
        Assert.Equal(2, hosts.Fetches(JwksUri));

        // The client now really rotates its key. Within the 5 minutes nothing is fetched, so the new kid is
        // still unknown; however many unknown kids arrive, the client's host is not asked again.
        served = KeySet(Jwk(OtherP256, "ec-new"));
        server.Clock.Advance(TimeSpan.FromMinutes(4));
        Assert.Equal(HttpStatusCode.BadRequest, await RefreshAsync("ec-new", OtherP256));
        Assert.Equal(HttpStatusCode.BadRequest, await RefreshAsync("ec-newer", OtherP256));
        Assert.Equal(2, hosts.Fetches(JwksUri));
        Assert.Equal(HttpStatusCode.OK, await RefreshAsync("ec-256", P256));   // the kept key still works

        // After 5 minutes the unknown kid is looked for again and found; the old key is gone with the old set.
        server.Clock.Advance(TimeSpan.FromMinutes(1));
        Assert.Equal(HttpStatusCode.OK, await RefreshAsync("ec-new", OtherP256));
        Assert.Equal(3, hosts.Fetches(JwksUri));
        Assert.Equal(HttpStatusCode.BadRequest, await RefreshAsync("ec-256", P256));
    }

    [Fact]
    public async Task A_failed_fetch_for_an_unknown_kid_neither_removes_the_kept_keys_nor_keeps_them_longer()
    {
        var hosts = new ClientHosts();
        using var server = ServerFor(hosts);
        var refreshToken = (string)(await SignInAsync(server))["refresh_token"]!;
        async Task<HttpStatusCode> RefreshAsync(string assertion)
        {
            var (status, body) = await TokenAsync(server, RefreshFields(refreshToken, assertion));
            if (status == HttpStatusCode.OK)
            {
                refreshToken = (string)JsonNode.Parse(body)!["refresh_token"]!;
            }
            else
            {
                Assert.Equal(Failed, body);
            }

            return status;
        }

        // The key host is down when someone sends an unknown kid in this client's name.
        server.Clock.Advance(TimeSpan.FromMinutes(30));
        hosts.Pages[JwksUri] = () => new HttpResponseMessage(HttpStatusCode.ServiceUnavailable);
        Assert.Equal(HttpStatusCode.BadRequest, await RefreshAsync(Sign(Claims(server), kid: "nobody", key: OtherP256)));
        Assert.Equal(2, hosts.Fetches(JwksUri));

        // The client is not locked out by that: its kept key works until the set's own hour is over.
        Assert.Equal(HttpStatusCode.OK, await RefreshAsync(Sign(Claims(server))));
        server.Clock.Advance(TimeSpan.FromMinutes(29));
        Assert.Equal(HttpStatusCode.OK, await RefreshAsync(Sign(Claims(server))));
        Assert.Equal(2, hosts.Fetches(JwksUri));

        // The hour is over and the host is still down: no key, no tokens.
        server.Clock.Advance(TimeSpan.FromMinutes(1));
        Assert.Equal(HttpStatusCode.BadRequest, await RefreshAsync(Sign(Claims(server))));
        Assert.Equal(3, hosts.Fetches(JwksUri));
    }

    [Fact]
    public async Task A_key_set_fetch_counts_against_the_same_ten_fetches_a_minute_and_a_busy_minute_is_not_kept_as_a_failure()
    {
        var hosts = new ClientHosts();
        for (var i = 0; i < 9; i++)
        {
            var url = $"https://filler{i}.example.org/oauth/metadata.json";
            hosts.Pages[url] = () => Json(Document(url));
        }

        using var server = ServerFor(hosts);
        var flow = await AuthorizeAsync(server);   // fetch 1: the client's document
        for (var i = 0; i < 9; i++)                // fetches 2 to 10
        {
            var url = $"https://filler{i}.example.org/oauth/metadata.json";
            using var response = await server.AuthorizeAsync(BuiltinAuthServer.AuthorizeParameters(url, new Uri(new Uri(url), "/callback").AbsoluteUri, BuiltinAuthServer.NewPkce().Challenge));
            Assert.Equal(HttpStatusCode.OK, response.StatusCode);
        }

        var (status, body) = await TokenAsync(server, CodeFields(flow, Sign(Claims(server))));

        Assert.Equal((HttpStatusCode.BadRequest, Failed), (status, body));
        Assert.Equal(0, hosts.Fetches(JwksUri));
        Assert.Contains(server.Logs.Lines, line => line.Contains("Client key set from keys.example.net not fetched: more than 10 fetches in the last minute."));

        // Not a failure of the key set: the next request after the minute fetches it. (The code has 60 s.)
        server.Clock.Advance(TimeSpan.FromSeconds(59));
        Assert.Equal((HttpStatusCode.BadRequest, Failed), await TokenAsync(server, CodeFields(flow, Sign(Claims(server)))));
        server.Clock.Advance(TimeSpan.FromSeconds(1));
        Assert.Equal(HttpStatusCode.OK, (await TokenAsync(server, CodeFields(flow, Sign(Claims(server))))).Status);
        Assert.Equal(1, hosts.Fetches(JwksUri));
    }

    [Theory]
    [InlineData("10.0.0.5")]
    [InlineData("127.0.0.1")]
    [InlineData("169.254.169.254")]
    [InlineData("::1")]
    [InlineData("fd00::5")]
    public async Task A_jwks_uri_whose_host_resolves_to_an_address_that_is_not_public_is_never_connected_to(string address)
    {
        // The document comes from the stub; the key set goes through the production handler and its connect
        // callback, with a resolver that answers without DNS. A connection would fail the test by hanging
        // on a real address or by reaching a listener; the refusal comes first.
        var hosts = new ClientHosts();
        var resolver = new Resolver(IPAddress.Parse(address));
        using var server = new BuiltinAuthServer(services =>
        {
            services.AddSingleton<IHostResolver>(resolver);
            services.AddSingleton<CimdHandlerFactory>(clients => new SplitHandler(hosts, MetadataDocumentClients.CreateHandler(clients)));
        });
        var flow = await AuthorizeAsync(server);

        var (status, body) = await TokenAsync(server, CodeFields(flow, Sign(Claims(server))));

        Assert.Equal((HttpStatusCode.BadRequest, Failed), (status, body));
        Assert.Equal(["keys.example.net"], resolver.Hosts);
        Assert.Contains(server.Logs.Lines, line => line.Contains("Client key set from keys.example.net refused: the host resolves to an address that is not public."));
    }

    // ---- behind the rate limit, and out of the log ----

    [Fact]
    public async Task Assertions_are_checked_behind_the_rate_limit_of_the_token_endpoint()
    {
        var hosts = new ClientHosts();
        using var server = ServerFor(hosts);
        const string ip = "198.51.100.77";
        var refreshToken = (string)(await SignInAsync(server))["refresh_token"]!;   // from the default address

        // The holder of a live refresh token sends assertions that cannot verify, each with another kid.
        for (var i = 0; i < OAuthServer.TokenRequestsPerMinute; i++)
        {
            var (status, body) = await TokenAsync(server, RefreshFields(refreshToken, Sign(Claims(server), kid: "kid-" + i)), ip);
            Assert.Equal((HttpStatusCode.BadRequest, Failed), (status, body));
        }

        var checkedSoFar = server.Logs.Lines.Count(line => line.Contains("Client assertion from " + ip));
        var fetchedSoFar = hosts.Fetches(JwksUri) + hosts.Fetches(ClientId);
        using var limited = await server.TokenRawAsync(RefreshFields(refreshToken, Sign(Claims(server))), ip);

        Assert.Equal(HttpStatusCode.TooManyRequests, limited.StatusCode);
        Assert.Equal(OAuthServer.TokenRequestsPerMinute, checkedSoFar);
        Assert.Equal(checkedSoFar, server.Logs.Lines.Count(line => line.Contains("Client assertion from " + ip)));
        Assert.Equal(fetchedSoFar, hosts.Fetches(JwksUri) + hosts.Fetches(ClientId));
        Assert.Equal(2, hosts.Fetches(JwksUri));   // the first, and the one new fetch for an unknown kid

        // The refused request was not looked at: its assertion and the refresh token are still good.
        Assert.Equal(HttpStatusCode.OK, (await TokenAsync(server, RefreshFields(refreshToken, Sign(Claims(server))))).Status);
    }

    [Fact]
    public async Task Nothing_of_an_assertion_reaches_the_log()
    {
        using var server = ServerFor(new ClientHosts());
        var tokens = await SignInAsync(server);
        var good = Sign(Claims(server));
        var hostile = Sign(Claims(server, c => c["jti"] = "jti-with\r\nWarning forged line"), kid: "kid-with\r\nWarning forged line \u001b[31m");

        var (_, body) = await TokenAsync(server, RefreshFields((string)tokens["refresh_token"]!, good));
        var refreshToken = (string)JsonNode.Parse(body)!["refresh_token"]!;
        await TokenAsync(server, RefreshFields(refreshToken, hostile));
        await TokenAsync(server, RefreshFields(refreshToken, Sign(Claims(server), key: OtherP256)));

        var log = string.Join("\n", server.Logs.Lines);
        foreach (var assertion in new[] { good, hostile })
        {
            Assert.All(assertion.Split('.'), part => Assert.DoesNotContain(part, log));
        }

        Assert.DoesNotContain("forged line", log);
        Assert.DoesNotContain("kid-with", log);
        Assert.Equal(2, server.Logs.Lines.Count(line => line.Contains("Client assertion from 203.0.113.10 refused: ")));
    }

    private sealed class Resolver(IPAddress answer) : IHostResolver
    {
        private readonly List<string> _hosts = [];

        public IReadOnlyList<string> Hosts { get { lock (_hosts) { return [.. _hosts]; } } }

        public Task<IPAddress[]> ResolveAsync(string host, CancellationToken cancellationToken)
        {
            lock (_hosts)
            {
                _hosts.Add(host);
            }

            return Task.FromResult(new[] { answer });
        }
    }

    // The client's document from the stub, everything else through the real handler.
    private sealed class SplitHandler(ClientHosts hosts, HttpMessageHandler real) : HttpMessageHandler
    {
        private readonly HttpMessageInvoker _real = new(real, disposeHandler: true);

        protected override Task<HttpResponseMessage> SendAsync(HttpRequestMessage request, CancellationToken cancellationToken) =>
            request.RequestUri!.AbsoluteUri == ClientId ? Task.FromResult(hosts.Answer(request)) : _real.SendAsync(request, cancellationToken);

        protected override void Dispose(bool disposing)
        {
            if (disposing)
            {
                _real.Dispose();
            }

            base.Dispose(disposing);
        }
    }
}
