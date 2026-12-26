using System.Net;
using System.Net.Http.Headers;
using System.Net.Sockets;
using System.Text.Json;
using Microsoft.Extensions.Logging;

namespace No2SQL.Hosting.OAuth;

/// <summary>Resolves a host name to addresses. Replaced in tests (R32); not configurable.</summary>
internal interface IHostResolver
{
    Task<IPAddress[]> ResolveAsync(string host, CancellationToken cancellationToken);
}

/// <summary>Decides whether a metadata-document fetch may connect to an address. Replaced in tests (R32); not configurable.</summary>
internal interface ICimdAddressPolicy
{
    bool IsAllowed(IPAddress address);
}

/// <summary>Creates the HTTP handler for metadata-document fetches. Replaced in tests (R32); not configurable.</summary>
internal delegate HttpMessageHandler CimdHandlerFactory(MetadataDocumentClients clients);

internal sealed class SystemHostResolver : IHostResolver
{
    public Task<IPAddress[]> ResolveAsync(string host, CancellationToken cancellationToken) => Dns.GetHostAddressesAsync(host, cancellationToken);
}

/// <summary>
/// Public unicast addresses only (R8): refuses loopback, private, shared (CGNAT), link-local (including the
/// cloud metadata address 169.254.169.254), multicast, reserved, unspecified, documentation and benchmarking
/// ranges, IPv6 unique-local, site-local and link-local, IPv4-mapped forms of all of them, 6to4 forms of
/// private IPv4, Teredo, NAT64 and ORCHID.
/// </summary>
internal sealed class PublicAddressPolicy : ICimdAddressPolicy
{
    public bool IsAllowed(IPAddress address)
    {
        if (address.IsIPv4MappedToIPv6)
        {
            return IsPublicV4(address.MapToIPv4().GetAddressBytes());
        }

        var bytes = address.GetAddressBytes();
        if (address.AddressFamily == AddressFamily.InterNetwork)
        {
            return IsPublicV4(bytes);
        }

        if (address.AddressFamily != AddressFamily.InterNetworkV6)
        {
            return false;
        }

        // Global unicast is 2000::/3; everything outside it (::, ::1, fc00::/7, fe80::/10, fec0::/10, ff00::/8, 64:ff9b::/96 ...) is refused.
        if ((bytes[0] & 0xE0) != 0x20)
        {
            return false;
        }

        var first16 = (bytes[0] << 8) | bytes[1];
        var second16 = (bytes[2] << 8) | bytes[3];
        if (first16 == 0x2001 && second16 == 0x0db8)
        {
            return false;   // 2001:db8::/32 documentation
        }

        if (first16 == 0x2001 && second16 < 0x0200)
        {
            return false;   // 2001::/23 IETF protocol assignments: Teredo, ORCHID, benchmarking
        }

        if (first16 == 0x3fff && (bytes[2] & 0xF0) == 0)
        {
            return false;   // 3fff::/20 documentation
        }

        if (first16 == 0x2002)
        {
            return IsPublicV4(bytes[2..6]);   // 6to4 carries an IPv4 address
        }

        return true;
    }

    private static bool IsPublicV4(byte[] b) => !(
        b[0] == 0                                        // 0.0.0.0/8
        || b[0] == 10                                    // 10.0.0.0/8
        || (b[0] == 100 && (b[1] & 0xC0) == 64)          // 100.64.0.0/10 shared address space
        || b[0] == 127                                   // loopback
        || (b[0] == 169 && b[1] == 254)                  // link-local, cloud metadata
        || (b[0] == 172 && (b[1] & 0xF0) == 16)          // 172.16.0.0/12
        || (b[0] == 192 && b[1] == 0 && b[2] == 0)       // 192.0.0.0/24 protocol assignments
        || (b[0] == 192 && b[1] == 0 && b[2] == 2)       // documentation
        || (b[0] == 192 && b[1] == 88 && b[2] == 99)     // 6to4 relay anycast
        || (b[0] == 192 && b[1] == 168)                  // 192.168.0.0/16
        || (b[0] == 198 && (b[1] & 0xFE) == 18)          // 198.18.0.0/15 benchmarking
        || (b[0] == 198 && b[1] == 51 && b[2] == 100)    // documentation
        || (b[0] == 203 && b[1] == 0 && b[2] == 113)     // documentation
        || b[0] >= 224);                                 // multicast, reserved, broadcast
}

/// <summary>
/// Client ID Metadata Document clients (threat model R8 to R10): a <c>client_id</c> that is an https URL is
/// fetched, under these limits, and becomes a client whose redirect URIs are on that URL's host.
/// <list type="bullet">
/// <item>Only <c>https://</c> on port 443 to a DNS name; every resolved address must be public, checked in the
/// connect callback so the connection goes to the checked address; no redirects; no proxy.</item>
/// <item>Connect 3 s, total 5 s, 64 KiB, <c>application/json</c>; at most 10 fetches a minute; one at a time per
/// host; successes cached 1 hour and failures 5 minutes, in memory only; never retried.</item>
/// <item>A document may declare <c>token_endpoint_auth_method</c> <c>none</c> (a public client) or
/// <c>private_key_jwt</c> with a <c>jwks_uri</c> (release 1.2.1, R33). The key set at that URL is fetched
/// through <see cref="FetchKeySetAsync"/>: the same URL rules, address check, limits and fetch budget.
/// Shared-secret methods are refused.</item>
/// </list>
/// </summary>
internal sealed class MetadataDocumentClients : IDisposable
{
    public static readonly TimeSpan ConnectTimeout = TimeSpan.FromSeconds(3);
    public static readonly TimeSpan TotalTimeout = TimeSpan.FromSeconds(5);
    public const int MaxDocumentBytes = 64 * 1024;
    public const int FetchesPerMinute = 10;
    public const int MaxLoggedAuthMethodLength = 64;
    public static readonly TimeSpan SuccessCache = TimeSpan.FromHours(1);
    public static readonly TimeSpan FailureCache = TimeSpan.FromMinutes(5);

    private static readonly string[] ReservedSuffixes = [".localhost", ".local", ".internal", ".localdomain", ".home.arpa"];
    private static readonly string[] DocumentMediaTypes = ["application/json"];
    private static readonly string[] KeySetMediaTypes = ["application/json", "application/jwk-set+json"];
    private const string DocumentLabel = "Client metadata document";
    private const string KeySetLabel = "Client key set";

    private readonly IHostResolver _resolver;
    private readonly ICimdAddressPolicy _policy;
    private readonly TimeProvider _clock;
    private readonly ILogger _log;
    private readonly HttpClient _http;
    private readonly SlidingWindowLimiter _fetchLimit;

    private readonly Dictionary<string, (ResolvedClient? Client, DateTimeOffset Until)> _cache = new(StringComparer.Ordinal);
    private readonly Dictionary<string, Task<ResolvedClient?>> _inFlight = new(StringComparer.Ordinal);
    private readonly Dictionary<string, SemaphoreSlim> _hostLocks = new(StringComparer.OrdinalIgnoreCase);
    private readonly object _gate = new();

    public MetadataDocumentClients(IHostResolver resolver, ICimdAddressPolicy policy, TimeProvider clock, ILogger<MetadataDocumentClients> log, CimdHandlerFactory handlerFactory)
    {
        _resolver = resolver;
        _policy = policy;
        _clock = clock;
        _log = log;
        _fetchLimit = new SlidingWindowLimiter(FetchesPerMinute, TimeSpan.FromMinutes(1), clock);
        _http = new HttpClient(handlerFactory(this), disposeHandler: true) { Timeout = Timeout.InfiniteTimeSpan };
    }

    /// <summary>The production handler: no proxy, no redirects, no cookies, 3 s connect, and the address check in the connect callback.</summary>
    public static HttpMessageHandler CreateHandler(MetadataDocumentClients clients) => new SocketsHttpHandler
    {
        UseProxy = false,
        AllowAutoRedirect = false,
        UseCookies = false,
        AutomaticDecompression = DecompressionMethods.None,
        ConnectTimeout = ConnectTimeout,
        PooledConnectionLifetime = TimeSpan.FromMinutes(1),
        MaxResponseHeadersLength = 16,   // KiB
        ConnectCallback = clients.ConnectAsync,
    };

    /// <summary>True when a client_id is meant as a metadata document URL (it starts with https://).</summary>
    public static bool IsMetadataDocumentUrl(string clientId) => clientId.StartsWith("https://", StringComparison.Ordinal);

    /// <summary>
    /// The URL rules that need no network (R8): https, port 443, a DNS name with a dot that is not an IP
    /// literal, localhost or a local-only suffix, a path, no user info or fragment. Returns the reason, or null.
    /// </summary>
    public static string? CheckUrl(string clientId)
    {
        if (clientId.Length > RedirectUriRules.MaxLength || clientId.Any(c => char.IsControl(c) || char.IsWhiteSpace(c) || c == '\\')
            || !Uri.TryCreate(clientId, UriKind.Absolute, out var uri))
        {
            return "not a valid URL";
        }

        if (uri.Scheme != Uri.UriSchemeHttps)
        {
            return "not https";
        }

        if (!string.IsNullOrEmpty(uri.UserInfo) || clientId.Contains('#'))
        {
            return "has user info or a fragment";
        }

        if (uri.Port != 443)
        {
            return "not on port 443";
        }

        if (uri.HostNameType != UriHostNameType.Dns)
        {
            return "the host is an IP address";
        }

        var host = uri.IdnHost.TrimEnd('.');
        if (!host.Contains('.') || string.Equals(host, "localhost", StringComparison.OrdinalIgnoreCase)
            || ReservedSuffixes.Any(s => host.EndsWith(s, StringComparison.OrdinalIgnoreCase)))
        {
            return "the host is not a public DNS name";
        }

        if (uri.AbsolutePath.Length <= 1)
        {
            return "the URL has no path";
        }

        return null;
    }

    /// <summary>The client described by the document at <paramref name="clientId"/>, or null when it cannot be used.</summary>
    public async Task<ResolvedClient?> ResolveAsync(string clientId, CancellationToken cancellationToken)
    {
        if (CheckUrl(clientId) is { } reason)
        {
            _log.LogWarning("Client metadata document refused: {Reason}.", reason);
            return null;
        }

        Task<ResolvedClient?> task;
        lock (_gate)
        {
            if (_cache.TryGetValue(clientId, out var cached) && cached.Until > _clock.GetUtcNow())
            {
                return cached.Client;
            }

            if (!_inFlight.TryGetValue(clientId, out task!))
            {
                // A fetch that is already over (refused by the limit) has cleaned up after itself; registering
                // it now would leave its answer in place of every later fetch. One still running takes the
                // lock before it removes itself, so it cannot do that before it is registered here.
                task = FetchAndCacheAsync(clientId);
                if (!task.IsCompleted)
                {
                    _inFlight[clientId] = task;
                }
            }
        }

        // The caller's cancellation stops the wait, not the shared fetch (which has its own 5 s limit).
        return await task.WaitAsync(cancellationToken);
    }

    /// <summary>
    /// Fetches the key set of a <c>private_key_jwt</c> client from its <c>jwks_uri</c>, under the rules of a
    /// metadata document (R8, R9): the URL rules of <see cref="CheckUrl"/>, public addresses only, no
    /// redirects, no proxy, 5 s, 64 KiB, one fetch at a time per host and the same 10 fetches a minute.
    /// The media type is <c>application/json</c> or <c>application/jwk-set+json</c> (RFC 7517).
    /// Nothing is cached or retried here; the caller keeps the result.
    /// </summary>
    public async Task<KeySetFetch> FetchKeySetAsync(string jwksUri)
    {
        if (CheckUrl(jwksUri) is { } reason)
        {
            _log.LogWarning("Client key set refused: {Reason}.", reason);
            return KeySetFetch.Failed;
        }

        var host = new Uri(jwksUri).IdnHost;
        if (!_fetchLimit.TryAcquire("global", out _))
        {
            _log.LogWarning("Client key set from {Host} not fetched: more than {Limit} fetches in the last minute.", host, FetchesPerMinute);
            return KeySetFetch.NotNow;
        }

        var body = await FetchBodyAsync(jwksUri, host, KeySetMediaTypes, KeySetLabel);
        return body is null ? KeySetFetch.Failed : new KeySetFetch(body, Limited: false);
    }

    public void Dispose() => _http.Dispose();

    private async Task<ResolvedClient?> FetchAndCacheAsync(string clientId)
    {
        var host = new Uri(clientId).IdnHost;
        ResolvedClient? client = null;
        var cacheable = true;
        try
        {
            if (!_fetchLimit.TryAcquire("global", out _))
            {
                cacheable = false;   // a busy minute is not the client's fault
                _log.LogWarning("Client metadata document from {Host} not fetched: more than {Limit} fetches in the last minute.", host, FetchesPerMinute);
                return null;
            }

            client = await FetchAsync(clientId, host);
            return client;
        }
        finally
        {
            lock (_gate)
            {
                _inFlight.Remove(clientId);
                if (cacheable)
                {
                    var now = _clock.GetUtcNow();
                    foreach (var stale in _cache.Where(c => c.Value.Until <= now).Select(c => c.Key).ToList())
                    {
                        _cache.Remove(stale);
                    }

                    _cache[clientId] = (client, now + (client is null ? FailureCache : SuccessCache));
                }
            }
        }
    }

    private async Task<ResolvedClient?> FetchAsync(string clientId, string host)
    {
        var body = await FetchBodyAsync(clientId, host, DocumentMediaTypes, DocumentLabel);
        return body is null ? null : Validate(clientId, host, body);
    }

    // One guarded GET (R8, R9): the body, or null with the reason logged.
    private async Task<byte[]?> FetchBodyAsync(string url, string host, string[] mediaTypes, string what)
    {
        using var timeout = new CancellationTokenSource(TotalTimeout, _clock);
        SemaphoreSlim hostLock;
        lock (_gate)
        {
            if (!_hostLocks.TryGetValue(host, out hostLock!))
            {
                _hostLocks[host] = hostLock = new SemaphoreSlim(1, 1);
            }
        }

        try
        {
            await hostLock.WaitAsync(timeout.Token);
            try
            {
                using var request = new HttpRequestMessage(HttpMethod.Get, url);
                foreach (var mediaType in mediaTypes)
                {
                    request.Headers.Accept.Add(new MediaTypeWithQualityHeaderValue(mediaType));
                }

                using var response = await _http.SendAsync(request, HttpCompletionOption.ResponseHeadersRead, timeout.Token);

                if (response.StatusCode != HttpStatusCode.OK)
                {
                    return Refuse<byte[]>(what, host, $"HTTP {(int)response.StatusCode}");
                }

                if (!mediaTypes.Contains(response.Content.Headers.ContentType?.MediaType, StringComparer.OrdinalIgnoreCase))
                {
                    return Refuse<byte[]>(what, host, $"the response is not {string.Join(" or ", mediaTypes)}");
                }

                if (response.Content.Headers.ContentLength > MaxDocumentBytes)
                {
                    return Refuse<byte[]>(what, host, "the document is larger than 64 KiB");
                }

                var body = await ReadAtMostAsync(await response.Content.ReadAsStreamAsync(timeout.Token), MaxDocumentBytes, timeout.Token);
                return body ?? Refuse<byte[]>(what, host, "the document is larger than 64 KiB");
            }
            finally
            {
                hostLock.Release();
            }
        }
        catch (OperationCanceledException) when (timeout.IsCancellationRequested)
        {
            return Refuse<byte[]>(what, host, "no complete answer within 5 seconds");
        }
        catch (Exception ex) when (ex is CimdAddressRefusedException || ex.InnerException is CimdAddressRefusedException)
        {
            return Refuse<byte[]>(what, host, "the host resolves to an address that is not public");
        }
        catch (Exception ex) when (ex is HttpRequestException or IOException or SocketException or System.Security.Authentication.AuthenticationException)
        {
            return Refuse<byte[]>(what, host, $"the fetch failed ({ex.GetType().Name})");
        }
    }

    // R10: the document's client_id is the URL, every redirect URI is on the same host (or loopback), and the
    // client is public or, with a jwks_uri that passes the URL rules, authenticates with private_key_jwt (R33).
    private ResolvedClient? Validate(string clientId, string host, byte[] body)
    {
        try
        {
            using var document = JsonDocument.Parse(body);
            var root = document.RootElement;
            if (root.ValueKind != JsonValueKind.Object
                || !root.TryGetProperty("client_id", out var id) || id.ValueKind != JsonValueKind.String
                || !string.Equals(id.GetString(), clientId, StringComparison.Ordinal))
            {
                return Refuse(host, "the document's client_id is not the URL it was fetched from");
            }

            ClientKeys? keys = null;
            if (root.TryGetProperty("token_endpoint_auth_method", out var method)
                && (method.ValueKind != JsonValueKind.String || method.GetString() != "none"))
            {
                if (method.ValueKind != JsonValueKind.String || method.GetString() != ClientAssertionValidator.Method)
                {
                    return Refuse(host, $"token_endpoint_auth_method is neither none nor private_key_jwt (the document declares {DescribeAuthMethod(method)})");
                }

                keys = ReadClientKeys(root, out var keysReason);
                if (keys is null)
                {
                    return Refuse(host, keysReason);
                }
            }

            if (!root.TryGetProperty("redirect_uris", out var uris) || uris.ValueKind != JsonValueKind.Array
                || uris.GetArrayLength() is 0 or > RedirectUriRules.MaxCount)
            {
                return Refuse(host, "redirect_uris is missing or has more than 10 entries");
            }

            var redirectUris = new List<string>();
            foreach (var entry in uris.EnumerateArray())
            {
                var value = entry.ValueKind == JsonValueKind.String ? entry.GetString() : null;
                if (!RedirectUriRules.IsAcceptable(value) || !OnHost(value!, host))
                {
                    return Refuse(host, "a redirect URI is not https on the client's own host");
                }

                redirectUris.Add(value!);
            }

            var name = root.TryGetProperty("client_name", out var n) && n.ValueKind == JsonValueKind.String ? ClientNames.Clean(n.GetString()) : null;
            _log.LogInformation(
                keys is null ? "Client metadata document from {Host} accepted." : "Client metadata document from {Host} accepted; the client signs in with private_key_jwt.",
                host);
            return new ResolvedClient(clientId, IsMetadataDocument: true, name, host, redirectUris, keys);
        }
        catch (JsonException)
        {
            return Refuse(host, "the document is not valid JSON");
        }
    }

    // What a private_key_jwt document must say about its keys: a jwks_uri that passes the same URL rules as
    // the client_id (R8), no keys inside the document, and no pinned algorithm other than an asymmetric one.
    private static ClientKeys? ReadClientKeys(JsonElement root, out string reason)
    {
        reason = "";
        if (root.TryGetProperty("jwks", out _))
        {
            reason = "private_key_jwt with the keys inside the document (jwks) is not supported; the document needs a jwks_uri and no jwks";
            return null;
        }

        if (!root.TryGetProperty("jwks_uri", out var uri) || uri.ValueKind != JsonValueKind.String)
        {
            reason = "private_key_jwt without a jwks_uri";
            return null;
        }

        var jwksUri = uri.GetString()!;
        if (CheckUrl(jwksUri) is { } urlReason)
        {
            reason = $"the jwks_uri cannot be used ({urlReason})";
            return null;
        }

        string? algorithm = null;
        if (root.TryGetProperty("token_endpoint_auth_signing_alg", out var alg))
        {
            algorithm = alg.ValueKind == JsonValueKind.String ? alg.GetString() : null;
            if (algorithm is null || !ClientAssertionValidator.Algorithms.Contains(algorithm, StringComparer.Ordinal))
            {
                reason = "token_endpoint_auth_signing_alg is not one of " + string.Join(", ", ClientAssertionValidator.Algorithms);
                return null;
            }
        }

        return new ClientKeys(jwksUri, algorithm);
    }

    private static bool OnHost(string redirectUri, string host)
    {
        var uri = new Uri(redirectUri);
        return uri.Scheme == Uri.UriSchemeHttp
            ? RedirectUriRules.IsLoopbackHost(uri)
            : string.Equals(uri.IdnHost.TrimEnd('.'), host.TrimEnd('.'), StringComparison.OrdinalIgnoreCase);
    }

    /// <summary>
    /// The method a refused document declares, for the log line, so the owner can see what the client asks
    /// for. The value is public but comes from a document any host can serve, so only the characters of the
    /// registered method names (ASCII letters, digits, <c>_</c> and <c>-</c>) are printed, anything else as
    /// <c>?</c>, and no more than <see cref="MaxLoggedAuthMethodLength"/> characters.
    /// </summary>
    internal static string DescribeAuthMethod(JsonElement method)
    {
        if (method.ValueKind != JsonValueKind.String)
        {
            return method.ValueKind switch
            {
                JsonValueKind.Null => "null, not a string",
                JsonValueKind.True or JsonValueKind.False => "a boolean, not a string",
                JsonValueKind.Number => "a number, not a string",
                JsonValueKind.Array => "an array, not a string",
                _ => "an object, not a string",
            };
        }

        var value = method.GetString()!;
        if (value.Length == 0)
        {
            return "an empty string";
        }

        var shown = string.Create(Math.Min(value.Length, MaxLoggedAuthMethodLength), value, static (span, source) =>
        {
            for (var i = 0; i < span.Length; i++)
            {
                var c = source[i];
                span[i] = char.IsAsciiLetterOrDigit(c) || c is '_' or '-' ? c : '?';
            }
        });

        return value.Length > MaxLoggedAuthMethodLength ? $"{shown}... ({value.Length} characters)" : shown;
    }

    private ResolvedClient? Refuse(string host, string reason) => Refuse<ResolvedClient>(DocumentLabel, host, reason);

    private T? Refuse<T>(string what, string host, string reason) where T : class
    {
        _log.LogWarning("{What} from {Host} refused: {Reason}.", what, host, reason);
        return null;
    }

    private static async Task<byte[]?> ReadAtMostAsync(Stream stream, int limit, CancellationToken cancellationToken)
    {
        await using (stream)
        {
            var buffer = new byte[limit + 1];
            var total = 0;
            int read;
            while ((read = await stream.ReadAsync(buffer.AsMemory(total), cancellationToken)) > 0)
            {
                total += read;
                if (total > limit)
                {
                    return null;
                }
            }

            return buffer[..total];
        }
    }

    // Resolves the host, refuses unless every address is public, and connects to one of the checked addresses.
    private async ValueTask<Stream> ConnectAsync(SocketsHttpConnectionContext context, CancellationToken cancellationToken)
    {
        var addresses = await _resolver.ResolveAsync(context.DnsEndPoint.Host, cancellationToken);
        if (addresses.Length == 0 || addresses.Any(a => !_policy.IsAllowed(a)))
        {
            throw new CimdAddressRefusedException();
        }

        SocketException? last = null;
        foreach (var address in addresses)
        {
            var socket = new Socket(address.AddressFamily, SocketType.Stream, ProtocolType.Tcp) { NoDelay = true };
            try
            {
                await socket.ConnectAsync(new IPEndPoint(address, context.DnsEndPoint.Port), cancellationToken);
                return new NetworkStream(socket, ownsSocket: true);
            }
            catch (SocketException ex)
            {
                socket.Dispose();
                last = ex;
            }
            catch
            {
                socket.Dispose();
                throw;
            }
        }

        throw last!;
    }
}

/// <summary>
/// The answer of a key set fetch: the body, or none. <see cref="Limited"/> is true when nothing was asked of
/// the host because the fetch budget of this minute is used up, which says nothing about the key set.
/// </summary>
internal readonly record struct KeySetFetch(byte[]? Body, bool Limited)
{
    public static readonly KeySetFetch Failed = new(null, Limited: false);
    public static readonly KeySetFetch NotNow = new(null, Limited: true);
}

/// <summary>A metadata-document host resolved to a non-public address.</summary>
internal sealed class CimdAddressRefusedException() : IOException("The host resolves to an address that is not public.");
