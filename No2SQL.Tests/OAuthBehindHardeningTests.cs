using System.Net;
using No2SQL.Hosting.OAuth;
using No2SQL.Tests.Infrastructure;

namespace No2SQL.Tests;

/// <summary>
/// The built-in sign-in behind the hardening layer (P2-6) as the real process builds it for the same
/// NO2SQL_PUBLIC_URL, with the hardening rate limiter on. The other OAuth tests run behind the same
/// layer with only its rate limiter off, because they need more requests from one address than it allows.
/// </summary>
public sealed class OAuthBehindHardeningTests : IDisposable
{
    private static CancellationToken Cancel => TestContext.Current.CancellationToken;

    private readonly BuiltinAuthServer _server = new(hardeningRateLimiter: true);

    public void Dispose() => _server.Dispose();

    [Fact]
    public async Task The_whole_sign_in_and_a_tool_call_pass_every_check_of_the_hardening_layer()
    {
        // Registration (JSON), the sign-in pages, their form posts with the public Origin, the token
        // exchange (form) and the MCP call (JSON, bearer token).
        var signedIn = await _server.SignInAsync();

        Assert.Equal(HttpStatusCode.OK, await _server.McpStatusAsync(signedIn.AccessToken));
        var (status, _) = await _server.RefreshAsync(signedIn.RefreshToken, signedIn.ClientId);
        Assert.Equal(HttpStatusCode.OK, status);
    }

    [Theory]
    [InlineData(OAuthServerEndpoints.AuthorizationServerMetadataPath)]
    [InlineData(OAuthServerEndpoints.JwksPath)]
    [InlineData("/.well-known/oauth-protected-resource/mcp")]
    public async Task The_public_host_is_accepted_and_any_other_host_is_refused(string path)
    {
        async Task<HttpStatusCode> Status(string host)
        {
            using var request = new HttpRequestMessage(HttpMethod.Get, path);
            request.Headers.Host = host;
            using var response = await _server.Client.SendAsync(request, Cancel);
            return response.StatusCode;
        }

        Assert.Equal(HttpStatusCode.BadRequest, await Status("evil.example"));
        Assert.Equal(HttpStatusCode.BadRequest, await Status("mcp.example.test.evil.example"));
        Assert.Equal(HttpStatusCode.OK, await Status(new Uri(BuiltinAuthServer.PublicUrl).Host));
    }

    [Fact]
    public async Task The_hardening_limit_for_one_address_comes_before_the_sign_in_servers_own_limits()
    {
        var clientId = await _server.RegisterAsync();
        var parameters = BuiltinAuthServer.AuthorizeParameters(clientId, "https://client.example.test/callback", BuiltinAuthServer.NewPkce().Challenge);

        var statuses = new List<HttpStatusCode>();
        for (var i = 0; i < 21; i++)
        {
            using var response = await _server.AuthorizeAsync(parameters, ip: "198.51.100.7");
            statuses.Add(response.StatusCode);
        }

        // 20 sign-in requests a minute for one address, then 429 from the hardening layer.
        Assert.All(statuses.Take(20), status => Assert.Equal(HttpStatusCode.OK, status));
        Assert.Equal(HttpStatusCode.TooManyRequests, statuses[20]);

        // Another address is not affected.
        using var other = await _server.AuthorizeAsync(parameters, ip: "198.51.100.8");
        Assert.Equal(HttpStatusCode.OK, other.StatusCode);
    }

    // The hardening layer also accepts the loopback origins of the listen address (a local MCP client
    // may call /mcp from one). The sign-in pages are stricter: their forms are only posted from the
    // public origin, so the sign-in server's own check (R17) refuses what the outer check lets through.
    [Fact]
    public async Task A_form_post_from_a_loopback_origin_passes_the_hardening_layer_and_is_refused_by_the_sign_in_server()
    {
        var loopback = BuiltinAuthServer.HardeningForPublicUrl().AllowedOrigins.First(origin => origin.StartsWith("http://127.0.0.1:", StringComparison.Ordinal));

        using var response = await _server.PostFormAsync(
            OAuthServerEndpoints.LoginPath,
            new Dictionary<string, string?> { ["password"] = _server.Password },
            origin: loopback);

        Assert.Equal(HttpStatusCode.Forbidden, response.StatusCode);
        Assert.NotEmpty(await response.Content.ReadAsByteArrayAsync(Cancel));   // the sign-in server's error page
    }

    [Fact]
    public async Task A_form_post_from_another_site_is_refused_before_it_reaches_the_sign_in_server()
    {
        var clientId = await _server.RegisterAsync();
        var parameters = BuiltinAuthServer.AuthorizeParameters(clientId, "https://client.example.test/callback", BuiltinAuthServer.NewPkce().Challenge);
        using var page = await _server.AuthorizeAsync(parameters);
        Assert.Equal(HttpStatusCode.OK, page.StatusCode);

        using var response = await _server.PostFormAsync(
            OAuthServerEndpoints.LoginPath,
            new Dictionary<string, string?> { ["password"] = _server.Password },
            origin: "https://another-site.example");

        Assert.Equal(HttpStatusCode.Forbidden, response.StatusCode);
        // The hardening layer's 403 has no body. The sign-in server's own refusal of another site's
        // Origin (R17, OAuthAuthorizeTests) is an error page, and stays as the second check.
        Assert.Empty(await response.Content.ReadAsByteArrayAsync(Cancel));
    }
}
