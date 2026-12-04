using System.Security.Claims;
using System.Text.Json;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Logging;
using ModelContextProtocol.Protocol;
using ModelContextProtocol.Server;
using No2SQL.Security;

namespace No2SQL.Hosting;

/// <summary>
/// One audit log line per tool call: the tool, the database and collection it was asked about, who
/// called, how it ended and how long it took. No other argument is logged, since any other value
/// (overrides, a source text) could carry data the caller did not mean to put in a log.
/// </summary>
internal static class ToolCallAudit
{
    public const string Category = "No2SQL.Audit";

    // The only arguments that are logged. Every tool that reads MongoDB names them this way.
    private const string DatabaseArgument = "databaseName";
    private const string CollectionArgument = "collectionName";

    // Long enough for any MongoDB name, short enough that one call cannot flood the log.
    internal const int MaxValueLength = 128;

    // The caller id comes from sign-in, not from the request, and sign-in keeps it to this length. It is
    // written in full: cut short, two callers with the same first characters would look like one.
    internal const int MaxCallerLength = BearerAuthenticationHandler.MaxSubjectLength;

    public static IMcpServerBuilder WithToolCallAudit(this IMcpServerBuilder builder) =>
        builder.WithRequestFilters(filters => filters.AddCallToolFilter(next => async (context, cancellationToken) =>
        {
            var services = context.Services;
            var clock = services?.GetService<TimeProvider>() ?? TimeProvider.System;
            var logger = services?.GetService<ILoggerFactory>()?.CreateLogger(Category);
            // Tests register their own. Product code registers none; one that did would have to be the
            // instance the console writer uses (SecretRedactor.Process), or the line would miss secrets.
            var redactor = services?.GetService<SecretRedactor>() ?? SecretRedactor.Process;
            var started = clock.GetTimestamp();
            var outcome = "exception";
            try
            {
                var result = await next(context, cancellationToken);
                outcome = result.IsError == true ? "error" : "ok";
                return result;
            }
            catch (OperationCanceledException) when (cancellationToken.IsCancellationRequested)
            {
                outcome = "cancelled";
                throw;
            }
            finally
            {
                if (logger is not null && logger.IsEnabled(LogLevel.Information))
                {
                    var arguments = context.Params?.Arguments;
                    logger.LogInformation(
                        "tool call: tool={Tool} database={Database} collection={Collection} caller={Caller} outcome={Outcome} duration_ms={DurationMs}",
                        Quote(context.Params?.Name, redactor),
                        Quote(StringArgument(arguments, DatabaseArgument), redactor),
                        Quote(StringArgument(arguments, CollectionArgument), redactor),
                        Quote(CallerId(context.User), redactor, MaxCallerLength),
                        outcome,
                        (long)clock.GetElapsedTime(started).TotalMilliseconds);
                }
            }
        }));

    /// <summary>
    /// Who called: the "sub" (or name identifier) claim of a signed-in caller, otherwise "anonymous" (a
    /// stdio client, or an HTTP request while HTTP mode has no authentication). Authentication (P2-4/P2-5)
    /// sets the claim; for a bearer token it is a hash prefix of the token, never the token itself.
    /// </summary>
    internal static string CallerId(ClaimsPrincipal? user)
    {
        if (user?.Identity?.IsAuthenticated != true)
        {
            return "anonymous";
        }

        return user.FindFirst("sub")?.Value ?? user.FindFirst(ClaimTypes.NameIdentifier)?.Value ?? "authenticated";
    }

    private static string? StringArgument(IDictionary<string, JsonElement>? arguments, string name) =>
        arguments is not null && arguments.TryGetValue(name, out var value) && value.ValueKind == JsonValueKind.String
            ? value.GetString()
            : null;

    // Values come from the caller, so they are JSON-quoted: a newline or a quote in a name cannot
    // start a fake log line or break the key=value layout. "-" means the argument was not given.
    //
    // A caller can paste a secret into a name (the token into databaseName, say). The console writer
    // masks secrets in the finished line, but by then the value may be cut, or escaped (JSON encoding
    // writes + as \u002B, as it does ' & < > " ` and non-ASCII), and no longer match. So the raw value
    // is masked first, then cut, then encoded.
    internal static string Quote(string? value, SecretRedactor redactor, int maxLength = MaxValueLength)
    {
        if (value is null)
        {
            return "-";
        }

        value = redactor.Redact(value);
        if (value.Length > maxLength)
        {
            value = value[..maxLength] + "...";
        }

        return $"\"{JsonEncodedText.Encode(value)}\"";
    }
}
