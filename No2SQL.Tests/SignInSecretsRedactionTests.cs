using System.Security.Cryptography;
using Microsoft.Extensions.Time.Testing;
using No2SQL.Hosting;
using No2SQL.Hosting.OAuth;
using No2SQL.Security;

namespace No2SQL.Tests;

/// <summary>
/// The secrets of sign-in and the log redactor (P2-7): a generated owner password is shown once and is a
/// secret from then on, and the values sign-in really uses are masked, not only the raw variables.
/// </summary>
public sealed class SignInSecretsRedactionTests : IDisposable
{
    private readonly string _scratch = Path.Combine(Path.GetTempPath(), "no2sql-redaction-" + Guid.NewGuid().ToString("N"));

    public void Dispose()
    {
        try
        {
            Directory.Delete(_scratch, recursive: true);
        }
        catch (IOException)
        {
        }
    }

    private static string RandomValue() => Convert.ToBase64String(RandomNumberGenerator.GetBytes(32));

    private static int Count(string text, string value) => text.Split(value).Length - 1;

    [Fact]
    public void A_generated_owner_password_is_shown_once_and_masked_from_then_on()
    {
        var directory = new OAuthDataDirectory(_scratch);
        directory.EnsureExists();
        var (_, generated) = OwnerCredential.Resolve(configuredPassword: null, directory, new FakeTimeProvider());
        Assert.NotNull(generated);

        // The same kind of writer the server puts on the console.
        var redactor = new SecretRedactor();
        var console = new StringWriter();
        var output = new RedactingTextWriter(console, redactor);

        OwnerCredential.ShowGeneratedOnce(output, generated, directory, redactor);
        Assert.Equal(1, Count(console.ToString(), generated));   // the notice shows it, unmasked

        output.WriteLine($"Unhandled exception: sign-in failed for '{generated}'.");
        output.Write($"tool call: database=\"{generated}\"");

        var written = console.ToString();
        Assert.Equal(1, Count(written, generated));              // still only the notice
        Assert.Equal(2, Count(written, SecretRedactor.Mask));
    }

    [Fact]
    public void The_token_is_masked_as_sign_in_uses_it_when_the_variable_has_spaces_around_it()
    {
        var value = RandomValue();
        string? Variable(string name) => name == HttpAuthOptions.TokenVariable ? $"  {value} \n" : null;
        Assert.True(HttpAuthOptions.TryParse(Variable, out var auth, out var error), error);
        Assert.Equal(value, auth.StaticToken);   // trimmed: this is what a caller's token is compared with

        var redactor = new SecretRedactor();
        redactor.AddSecretVariables(Variable);   // the raw variable, as HTTP mode registers it
        auth.RegisterSecrets(redactor);

        Assert.Equal($"Authorization: Bearer {SecretRedactor.Mask}\"", redactor.Redact($"Authorization: Bearer {value}\""));
    }

    [Fact]
    public void The_configured_owner_password_is_one_of_the_settings_secrets()
    {
        var value = RandomValue();
        var auth = new HttpAuthOptions { Builtin = true, PublicUrl = new Uri("https://mcp.example.test"), OwnerPassword = value };
        var redactor = new SecretRedactor();

        auth.RegisterSecrets(redactor);

        Assert.Equal($"attempt '{SecretRedactor.Mask}'", redactor.Redact($"attempt '{value}'"));
    }
}
