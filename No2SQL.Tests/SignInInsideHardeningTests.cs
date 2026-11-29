using System.Net;
using System.Net.Http.Headers;
using System.Security.Cryptography;
using System.Text;
using Microsoft.AspNetCore.Builder;
using Microsoft.AspNetCore.Hosting;
using Microsoft.AspNetCore.Hosting.Server;
using Microsoft.AspNetCore.Hosting.Server.Features;
using Microsoft.Extensions.DependencyInjection;
using No2SQL.Hosting;
using No2SQL.Tests.Infrastructure;

namespace No2SQL.Tests;

/// <summary>
/// Where sign-in (P2-4) sits inside the hardening layer (P2-6): after the Origin check and the rate
/// limiter, before the body-size step. Each test fails if sign-in moves to the other side of one of them.
/// </summary>
public class SignInInsideHardeningTests
{
    private static CancellationToken Cancel => TestContext.Current.CancellationToken;

    internal const string ListTools = """{"jsonrpc":"2.0","id":1,"method":"tools/list"}""";

    internal static string RandomValue() => Convert.ToBase64String(RandomNumberGenerator.GetBytes(32));

    internal static HttpRequestMessage McpPost(string? bearer, string body = ListTools)
    {
        var request = new HttpRequestMessage(HttpMethod.Post, "/mcp")
        {
            Content = new StringContent(body, Encoding.UTF8, "application/json"),
        };
        request.Headers.Accept.ParseAdd("application/json, text/event-stream");
        request.Headers.Add("MCP-Protocol-Version", McpHttp.ProtocolVersion);
        if (bearer is not null)
        {
            request.Headers.Authorization = new AuthenticationHeaderValue("Bearer", bearer);
        }

        return request;
    }

    private static async Task<HttpStatusCode> StatusAsync(HttpClient client, HttpRequestMessage request)
    {
        using (request)
        {
            using var response = await client.SendAsync(request, Cancel);
            return response.StatusCode;
        }
    }

    [Fact]
    public async Task Guessed_tokens_use_up_the_rate_limit_before_they_are_checked()
    {
        var accepted = RandomValue();
        var hardening = HttpHardeningOptions.Defaults with { RateLimitPerIpPerMinute = 3 };
        using var app = new No2SqlHttpApp(hardening: hardening, auth: new HttpAuthOptions { StaticToken = accepted });
        using var client = app.CreateClient();

        var statuses = new List<HttpStatusCode>();
        for (var i = 0; i < 4; i++)
        {
            statuses.Add(await StatusAsync(client, McpPost(RandomValue())));
        }

        // Three guesses are answered 401. The fourth is not looked at any more.
        Assert.Equal(
            [HttpStatusCode.Unauthorized, HttpStatusCode.Unauthorized, HttpStatusCode.Unauthorized, HttpStatusCode.TooManyRequests],
            statuses);
    }

    [Fact]
    public async Task Calls_without_a_token_use_up_the_rate_limit_as_well()
    {
        var hardening = HttpHardeningOptions.Defaults with { RateLimitPerMinute = 2 };
        using var app = new No2SqlHttpApp(hardening: hardening, auth: new HttpAuthOptions { StaticToken = RandomValue() });
        using var client = app.CreateClient();

        var statuses = new List<HttpStatusCode>();
        for (var i = 0; i < 3; i++)
        {
            statuses.Add(await StatusAsync(client, McpPost(bearer: null)));
        }

        Assert.Equal([HttpStatusCode.Unauthorized, HttpStatusCode.Unauthorized, HttpStatusCode.TooManyRequests], statuses);
    }

    [Fact]
    public async Task A_body_over_the_limit_is_only_looked_at_after_sign_in()
    {
        var accepted = RandomValue();
        var hardening = HttpHardeningOptions.Defaults with { MaxBodyBytes = 1024 };
        using var app = new No2SqlHttpApp(hardening: hardening, auth: new HttpAuthOptions { StaticToken = accepted });
        using var client = app.CreateClient();
        var tooBig = ListTools + new string(' ', 4096);

        // Not signed in: 401, whatever the body is. The size is not what the caller is told about.
        Assert.Equal(HttpStatusCode.Unauthorized, await StatusAsync(client, McpPost(bearer: null, tooBig)));
        Assert.Equal(HttpStatusCode.Unauthorized, await StatusAsync(client, McpPost(RandomValue(), tooBig)));

        // Signed in: the body-size step runs.
        Assert.Equal(HttpStatusCode.RequestEntityTooLarge, await StatusAsync(client, McpPost(accepted, tooBig)));
        Assert.Equal(HttpStatusCode.OK, await StatusAsync(client, McpPost(accepted)));
    }

    // A page on another site is refused before sign-in is looked at (403, not 401), and the right
    // token does not get it past the check either.
    [Theory]
    [InlineData(false)]
    [InlineData(true)]
    public async Task A_page_on_another_site_is_refused_with_or_without_the_right_token(bool signedIn)
    {
        var accepted = RandomValue();
        using var app = new No2SqlHttpApp(auth: new HttpAuthOptions { StaticToken = accepted });
        using var client = app.CreateClient();
        using var request = McpPost(signedIn ? accepted : null);
        request.Headers.TryAddWithoutValidation("Origin", "https://another-site.example");

        using var response = await client.SendAsync(request, Cancel);

        Assert.Equal(HttpStatusCode.Forbidden, response.StatusCode);
        Assert.False(response.Headers.Contains("WWW-Authenticate"));
        Assert.False(response.Headers.Contains("Access-Control-Allow-Origin"));
    }

    [Theory]
    [InlineData(false)]
    [InlineData(true)]
    public async Task A_401_keeps_its_challenge_and_carries_the_security_headers(bool identityProvider)
    {
        var idp = new TestIdentityProvider();
        using var app = identityProvider
            ? new No2SqlHttpApp(idp.Register, auth: TestIdentityProvider.Options())
            : new No2SqlHttpApp(auth: new HttpAuthOptions { StaticToken = RandomValue() });
        using var client = app.CreateClient();
        using var request = McpPost(bearer: null);

        using var response = await client.SendAsync(request, Cancel);

        Assert.Equal(HttpStatusCode.Unauthorized, response.StatusCode);
        Assert.Equal(
            identityProvider
                ? "Bearer resource_metadata=\"https://mcp.example.test/.well-known/oauth-protected-resource/mcp\", scope=\"mcp:tools\""
                : "Bearer",
            response.Headers.WwwAuthenticate.ToString());
        Assert.Equal("nosniff", response.Headers.GetValues("X-Content-Type-Options").Single());
        Assert.Equal("DENY", response.Headers.GetValues("X-Frame-Options").Single());
        Assert.Equal("no-referrer", response.Headers.GetValues("Referrer-Policy").Single());
        Assert.Equal("default-src 'none'; frame-ancestors 'none'", response.Headers.GetValues("Content-Security-Policy").Single());
        Assert.Equal("no-store", response.Headers.CacheControl?.ToString());
        Assert.Empty(await response.Content.ReadAsByteArrayAsync(Cancel));
    }
}

/// <summary>
/// The same order on the host the shipped server uses: a WebApplication on Kestrel, built as
/// <see cref="HttpServer.RunAsync"/> builds it. A WebApplication adds authentication and authorization
/// by itself, at the front of the pipeline, when it decides the application left them out. That would
/// put sign-in before the rate limiter in the real process only, where the in-memory tests cannot see it.
/// </summary>
public sealed class SignInInsideHardeningOnKestrelTests : IAsyncDisposable
{
    private static CancellationToken Cancel => TestContext.Current.CancellationToken;

    private readonly string _accepted = SignInInsideHardeningTests.RandomValue();
    private readonly WebApplication _app;
    private readonly HttpClient _client;

    public SignInInsideHardeningOnKestrelTests()
    {
        var hardening = HttpHardeningOptions.Defaults with { RateLimitPerIpPerMinute = 6, MaxBodyBytes = 1024 };
        var builder = WebApplication.CreateEmptyBuilder(new WebApplicationOptions());
        builder.WebHost.UseKestrelCore().ConfigureKestrel(kestrel =>
        {
            HttpHardening.ConfigureLimits(kestrel, hardening);
            kestrel.Listen(IPAddress.Loopback, 0);
        });
        HttpServer.ConfigureServices(builder.Services, mongoConnectionString: null, new HttpAuthOptions { StaticToken = _accepted }, hardening);
        _app = builder.Build();
        HttpServer.ConfigurePipeline(_app);
        _app.StartAsync(TestContext.Current.CancellationToken).GetAwaiter().GetResult();

        var address = _app.Services.GetRequiredService<IServer>().Features.Get<IServerAddressesFeature>()!.Addresses.Single();
        _client = new HttpClient { BaseAddress = new Uri(address) };
    }

    public async ValueTask DisposeAsync()
    {
        _client.Dispose();
        await _app.DisposeAsync();
    }

    private async Task<HttpStatusCode> StatusAsync(string? bearer, bool bodyOverTheLimit = false, string? origin = null)
    {
        using var request = SignInInsideHardeningTests.McpPost(
            bearer, bodyOverTheLimit ? SignInInsideHardeningTests.ListTools + new string(' ', 4096) : SignInInsideHardeningTests.ListTools);
        if (origin is not null)
        {
            request.Headers.TryAddWithoutValidation("Origin", origin);
        }

        // As in KestrelLimitsTests: a body the server answers without reading is announced with
        // Expect: 100-continue, so the client gets the answer and never sends the body. Without it the
        // connection closes under a client that is still writing.
        request.Headers.ExpectContinue = bodyOverTheLimit;

        using var response = await _client.SendAsync(request, Cancel);
        return response.StatusCode;
    }

    [Fact]
    public async Task Origin_check_then_rate_limiter_then_sign_in_then_body_size()
    {
        // Refused by the Origin check, before the limiter: it does not use up one of the six calls.
        Assert.Equal(HttpStatusCode.Forbidden, await StatusAsync(bearer: null, origin: "https://another-site.example"));

        // Calls 1 to 4: sign-in decides before the body is looked at.
        Assert.Equal(HttpStatusCode.Unauthorized, await StatusAsync(bearer: null, bodyOverTheLimit: true));
        Assert.Equal(HttpStatusCode.Unauthorized, await StatusAsync(SignInInsideHardeningTests.RandomValue(), bodyOverTheLimit: true));
        Assert.Equal(HttpStatusCode.RequestEntityTooLarge, await StatusAsync(_accepted, bodyOverTheLimit: true));
        Assert.Equal(HttpStatusCode.OK, await StatusAsync(_accepted));

        // Calls 5 and 6 are guesses. The seventh is not looked at any more, right token or not.
        Assert.Equal(HttpStatusCode.Unauthorized, await StatusAsync(SignInInsideHardeningTests.RandomValue()));
        Assert.Equal(HttpStatusCode.Unauthorized, await StatusAsync(SignInInsideHardeningTests.RandomValue()));
        Assert.Equal(HttpStatusCode.TooManyRequests, await StatusAsync(SignInInsideHardeningTests.RandomValue()));
        Assert.Equal(HttpStatusCode.TooManyRequests, await StatusAsync(_accepted));
    }
}
