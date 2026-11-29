using System.Net.Sockets;
using Microsoft.AspNetCore.Builder;
using Microsoft.AspNetCore.Hosting;
using Microsoft.AspNetCore.Http;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Hosting;
using Microsoft.Extensions.Logging;
using ModelContextProtocol.AspNetCore;
using No2SQL.Hosting.OAuth;
using No2SQL.Security;

namespace No2SQL.Hosting;

/// <summary>
/// HTTP mode (<c>--http</c> or NO2SQL_TRANSPORT=http): the same MCP server as stdio, served as
/// stateless Streamable HTTP at <see cref="McpPath"/>, plus a health check at <see cref="HealthPath"/>.
/// <see cref="ConfigureServices"/> and <see cref="ConfigurePipeline"/> are the whole application; the
/// test host (No2SQL.Tests) runs the same two methods on an in-memory server.
/// </summary>
internal static class HttpServer
{
    public const string McpPath = "/mcp";
    public const string HealthPath = "/healthz";

    // The complete health check answer. It never carries a version, an address or a MongoDB status.
    public const string HealthBody = "{\"status\":\"ok\"}";

    // Exit code for a start-up refusal caused by configuration (as opposed to a crash).
    private const int ConfigurationError = 2;

    public static async Task<int> RunAsync(StartupOptions options)
    {
        if (!HttpBindings.TryParse(Environment.GetEnvironmentVariable(HttpBindings.UrlsVariable), out var bindings, out var error))
        {
            Console.Error.WriteLine($"[No2SQL] {error}");
            return ConfigurationError;
        }

        // The sign-in settings are read before the hardening settings: both use NO2SQL_PUBLIC_URL, and
        // the sign-in rules for it are the stricter ones (https, no path), so their message is the one shown.
        if (!HttpAuthOptions.TryParse(Environment.GetEnvironmentVariable, out var auth, out error))
        {
            Console.Error.WriteLine($"[No2SQL] {error}");
            return ConfigurationError;
        }

        if (StartupRefusal(bindings, auth, options.AllowAnonymous) is { } refusal)
        {
            Console.Error.WriteLine($"[No2SQL] {refusal}");
            return ConfigurationError;
        }

        if (!HttpHardeningOptions.TryParse(Environment.GetEnvironmentVariable, bindings, out var hardening, out error))
        {
            Console.Error.WriteLine($"[No2SQL] {error}");
            return ConfigurationError;
        }

        // The built-in authorization server's data directory, keys and owner password are checked before
        // anything listens, and after every setting has been read: this step writes files and can show a
        // generated password, so it must not run for a start that a wrong setting stops anyway.
        // A generated password is shown here, once, on stderr: before the port is bound, so a port that
        // fails to bind cannot lose it.
        OAuthDataDirectory? oauthDirectory = null;
        OwnerCredential? ownerCredential = null;
        var oauthWarnings = new List<string>();
        if (auth.Builtin)
        {
            if (OAuthServerSetup.Prepare(auth, TimeProvider.System, out oauthDirectory, out ownerCredential, out var generatedPassword, out oauthWarnings) is { } oauthRefusal)
            {
                Console.Error.WriteLine($"[No2SQL] {oauthRefusal}");
                return ConfigurationError;
            }

            if (generatedPassword is not null)
            {
                // The one time it is shown on purpose. After this it is a secret like one set in
                // NO2SQL_OWNER_PASSWORD: a later log line or error text that contains it is masked.
                OwnerCredential.ShowGeneratedOnce(Console.Error, generatedPassword, oauthDirectory, SecretRedactor.Process);
            }
        }

        var exposed = bindings.Where(b => !b.IsLoopback).Select(b => b.DisplayUrl).ToList();

        // HTTP mode logs to stdout, the stream container platforms collect (in stdio mode stdout belongs
        // to the MCP protocol, so logs go to stderr there). The code shared with stdio writes its notices
        // and error ids with Console.Error, so that is pointed at stdout as well: one stream, in order.
        // Only a failed start-up (the refusals above, or a port that cannot be bound) is reported on stderr.
        // Both streams mask every secret this process knows (the connection string and its password,
        // the HTTP token, the owner password), exception text included. See SecretRedactor.
        RedactingTextWriter.InstallOnConsole(SecretRedactor.Process, includeStdout: true);
        SecretRedactor.Process.AddSecretVariables(Environment.GetEnvironmentVariable);
        auth.RegisterSecrets(SecretRedactor.Process);
        var stderr = Console.Error;
        Console.SetError(Console.Out);

        if (!No2SqlServices.TryReadMongoConnectionString(out var mongoConn, out var mongoError))
        {
            stderr.WriteLine($"[No2SQL] {mongoError}");
            return ConfigurationError;
        }

        // An empty builder on purpose: no appsettings.json, no ASPNETCORE_* or DOTNET_* variables and
        // no command-line configuration. The listen addresses come from NO2SQL_HTTP_URLS only, so the
        // check above cannot be bypassed by another configuration source adding an endpoint.
        var builder = WebApplication.CreateEmptyBuilder(new WebApplicationOptions());

        // ASP.NET Core's own categories are limited to warnings so request lines (path and query
        // string) are not logged. The level cannot be lowered from outside: there is no configuration source.
        // One line per entry with a UTC timestamp, the shape container log collectors expect. There is no
        // request or body logging (no UseHttpLogging), so Authorization, Cookie and Set-Cookie are never
        // logged; the audit line per tool call (ToolCallAudit) is the record of what was asked.
        // The sign-in handler's base class logs every unauthenticated request at Information; the
        // handler writes its own line with the reason instead.
        builder.Logging.AddSimpleConsole(console =>
        {
            console.SingleLine = true;
            console.UseUtcTimestamp = true;
            console.TimestampFormat = "yyyy-MM-ddTHH:mm:ss.fffZ ";
        });
        builder.Logging.AddFilter("Microsoft.AspNetCore", LogLevel.Warning);
        builder.Logging.AddFilter(typeof(BearerAuthenticationHandler).FullName, LogLevel.Warning);

        builder.WebHost.UseKestrelCore().ConfigureKestrel(kestrel =>
        {
            HttpHardening.ConfigureLimits(kestrel, hardening!);
            foreach (var binding in bindings)
            {
                if (binding.IsLocalhostName)
                {
                    kestrel.ListenLocalhost(binding.Port);
                }
                else if (binding.Address is { } address)
                {
                    kestrel.Listen(address, binding.Port);
                }
                else
                {
                    kestrel.ListenAnyIP(binding.Port);
                }
            }
        });

        if (oauthDirectory is not null && ownerCredential is not null)
        {
            builder.Services.AddSingleton(oauthDirectory);
            builder.Services.AddSingleton(ownerCredential);
        }

        ConfigureServices(builder.Services, mongoConn, auth, hardening);

        await using var app = builder.Build();
        ConfigurePipeline(app);

        var listenUrls = string.Join(", ", bindings.Select(b => b.DisplayUrl));
        try
        {
            await app.StartAsync();
        }
        catch (Exception ex) when (ex is IOException or SocketException)
        {
            // A port that is taken, or an address this machine does not have. The host has already
            // logged the details; finish with one line that names the setting to change.
            stderr.WriteLine($"[No2SQL] Could not listen on {listenUrls} ({ex.Message}). Check {HttpBindings.UrlsVariable}.");
            return 1;
        }

        // Written on every start, never only once.
        if (auth.RequiresSignIn)
        {
            var methods = new List<string>();
            if (auth.HasStaticToken)
            {
                methods.Add($"the bearer token in {HttpAuthOptions.TokenVariable}");
            }

            if (auth.HasAuthority)
            {
                methods.Add($"access tokens from {auth.Authority} for {auth.McpUrl} with scope {auth.Scope}");
            }

            if (auth.Builtin)
            {
                methods.Add($"access tokens from the built-in sign-in at {auth.Issuer} (data directory {auth.DataDirectory})");
            }

            Console.Out.WriteLine($"[No2SQL] Sign-in required on {McpPath}: {string.Join(", or ", methods)}.");

            foreach (var warning in oauthWarnings)
            {
                Console.Out.WriteLine($"[No2SQL] WARNING: {warning}");
            }

            if (auth.Builtin && auth.PublicUrl is { } publicUrl && publicUrl.IsLoopback)
            {
                Console.Out.WriteLine($"[No2SQL] Note: {HttpAuthOptions.PublicUrlVariable} is a loopback address, so only clients on this machine can sign in.");
            }
        }
        else if (exposed.Count > 0)
        {
            Console.Out.WriteLine(
                $"[No2SQL] WARNING: {StartupOptions.AllowAnonymousFlag} is set. {string.Join(", ", exposed)} has no authentication: anyone who can reach it can use the MongoDB tools.");
        }
        else
        {
            Console.Out.WriteLine(
                "[No2SQL] WARNING: HTTP mode has no authentication. It listens on this machine only; any local program can use the MongoDB tools.");
        }

        Console.Out.WriteLine($"[No2SQL] HTTP mode: MCP endpoint {McpPath} and health check {HealthPath} on {listenUrls}.");
        Console.Out.WriteLine($"[No2SQL] HTTP hardening: {hardening!.Summary()}.");
        foreach (var warning in hardening.Warnings)
        {
            Console.Out.WriteLine($"[No2SQL] WARNING: {warning}");
        }

        await app.WaitForShutdownAsync();
        return 0;
    }

    /// <summary>
    /// Why HTTP mode must not start with these settings, or null when it may. Without sign-in the
    /// server must not be reachable from other machines by accident: anything but a loopback address
    /// needs sign-in configured or the explicit --allow-anonymous flag.
    /// </summary>
    public static string? StartupRefusal(IReadOnlyList<HttpBinding> bindings, HttpAuthOptions auth, bool allowAnonymous)
    {
        if (allowAnonymous && auth.RequiresSignIn)
        {
            return $"{StartupOptions.AllowAnonymousFlag} cannot be combined with {HttpAuthOptions.TokenVariable}, {HttpAuthOptions.AuthorityVariable} or {HttpAuthOptions.BuiltinVariable}. " +
                "Remove the flag to require sign-in, or unset those variables to run without it.";
        }

        var exposed = bindings.Where(b => !b.IsLoopback).Select(b => b.DisplayUrl).ToList();
        if (exposed.Count > 0 && !auth.RequiresSignIn && !allowAnonymous)
        {
            return $"Refusing to start: {string.Join(", ", exposed)} can be reached from other machines and no sign-in is configured. " +
                $"Set {HttpAuthOptions.BuiltinVariable}=true, {HttpAuthOptions.TokenVariable} or {HttpAuthOptions.AuthorityVariable}, listen on a loopback address (the default is {HttpBindings.DefaultUrls}), " +
                $"or pass {StartupOptions.AllowAnonymousFlag} to expose the MongoDB tools to anyone who can reach that address.";
        }

        return null;
    }

    /// <summary>
    /// The services of HTTP mode: the shared No2SQL services and tools, routing, the hardening layer
    /// (<see cref="HttpHardening"/>), sign-in when it is configured, and the MCP SDK's Streamable HTTP
    /// transport.
    /// </summary>
    /// <param name="auth">The sign-in settings. Required on purpose: there is no default that could
    /// leave /mcp open by omission. Pass <see cref="HttpAuthOptions.None"/> for anonymous HTTP mode.</param>
    /// <param name="hardening">Null means the defaults for the default listen address.</param>
    public static void ConfigureServices(
        IServiceCollection services, string? mongoConnectionString, HttpAuthOptions auth, HttpHardeningOptions? hardening = null)
    {
        services.AddRoutingCore();
        services.AddHttpHardening(hardening ?? HttpHardeningOptions.Defaults);
        services.AddNo2SqlHttpAuth(auth);
        services
            .AddNo2SqlServices(mongoConnectionString)
            // Stateless Streamable HTTP: no Mcp-Session-Id, no GET stream, no legacy SSE endpoints.
            // Set explicitly so a later change of the SDK default cannot switch sessions on.
            .WithHttpTransport(transport => transport.SessionMode = HttpServerSessionMode.Stateless);
    }

    /// <summary>
    /// The whole request pipeline: the hardening layer around routing (see <see cref="HttpHardening"/>
    /// for the order), sign-in when it is configured, the MCP endpoint, the health check and (with an
    /// identity provider) the protected resource metadata. Any other path is a 404 with an empty body.
    /// There is deliberately no developer exception page, no static files, no HTTPS redirection, no
    /// CORS and no request logging.
    /// </summary>
    public static void ConfigurePipeline(IApplicationBuilder app)
    {
        var auth = app.ApplicationServices.GetRequiredService<HttpAuthOptions>();

        app.UseHttpHardeningBeforeRouting();

        // Sign-in runs inside the hardening layer, after the rate limiter and before the body-size
        // step: guessing tokens is rate limited, and only a signed-in caller can make the server
        // buffer a request body.
        app.UseHttpHardeningAfterRouting(signIn: auth.RequiresSignIn
            ? static pipeline =>
            {
                pipeline.UseAuthentication();
                pipeline.UseAuthorization();
            }
            : null);
        app.UseEndpoints(endpoints =>
        {
            // Liveness only: no authentication, no MongoDB call, a fixed body.
            endpoints.MapGet(HealthPath, static context =>
            {
                context.Response.ContentType = "application/json";
                context.Response.Headers.CacheControl = "no-store";
                return context.Response.WriteAsync(HealthBody);
            }).WithRequestTimeout("health");

            var mcp = endpoints.MapMcp(McpPath);
            if (auth.RequiresSignIn)
            {
                mcp.RequireAuthorization(HttpAuth.McpPolicy);
                endpoints.MapNo2SqlAuthEndpoints(auth);
            }
        });
    }
}
