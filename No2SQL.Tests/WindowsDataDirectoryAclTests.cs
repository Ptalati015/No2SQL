using System.Runtime.Versioning;
using System.Security.AccessControl;
using System.Security.Principal;
using Microsoft.Extensions.Time.Testing;
using No2SQL.Hosting;
using No2SQL.Hosting.OAuth;
using No2SQL.Tests.Infrastructure;
using static No2SQL.Hosting.OAuth.WindowsDataDirectoryAcl;

namespace No2SQL.Tests;

/// <summary>
/// The data directory permission check on Windows (threat model R25, 1.2.1 R1-3), and the same check in the
/// <c>No2SQL oauth</c> commands on every OS. The rules are tested on every OS through
/// <see cref="WindowsDataDirectoryAcl.Evaluate"/>; the tests that read and change real ACLs run on Windows only,
/// in the Windows job of Prepublish Gates.
/// </summary>
public sealed class WindowsDataDirectoryAclTests : IDisposable
{
    private const string Me = "S-1-5-21-1004336348-1177238915-682003330-1001";
    private const string SomeoneElse = "S-1-5-21-1004336348-1177238915-682003330-1002";
    private const string LocalService = "S-1-5-19";
    private const string NetworkService = "S-1-5-20";
    private const string CreatorOwner = "S-1-3-0";
    private const string Path = @"C:\no2sql";
    private const string Label = @"The data directory C:\no2sql";

    // FileSystemRights values, spelled out so the rules tests need no Windows-only type.
    private const uint ReadAndExecute = 0x1200A9;
    private const uint Modify = 0x1301BF;
    private const uint FullControl = 0x1F01FF;
    private const uint WriteData = 0x2;
    private const uint DeleteChild = 0x40;
    private const uint WriteAttributes = 0x100;
    private const uint WriteDac = 0x40000;
    private const uint GenericWrite = 0x40000000;
    private const uint Synchronize = 0x100000;
    private const uint GenericRead = 0x80000000;

    private static readonly User Standard = new(Me, new HashSet<string> { Users, AuthenticatedUsers, Everyone });
    private static readonly User Elevated = new(Me, new HashSet<string> { Users, AuthenticatedUsers, Everyone, Administrators });

    private readonly string _scratch = System.IO.Path.Combine(System.IO.Path.GetTempPath(), "no2sql-acl-" + Guid.NewGuid().ToString("N"));

    public void Dispose()
    {
        try
        {
            if (Directory.Exists(_scratch))
            {
                Directory.Delete(_scratch, recursive: true);
            }
        }
        catch (IOException)
        {
        }
    }

    private static string Name(string sid) => sid switch
    {
        Me => @"PC\owner",
        SomeoneElse => @"PC\guest",
        Users => @"BUILTIN\Users",
        Everyone => "Everyone",
        AuthenticatedUsers => @"NT AUTHORITY\Authenticated Users",
        Interactive => @"NT AUTHORITY\INTERACTIVE",
        _ => sid,
    };

    private static (string? Refusal, List<string> Warnings) Check(string? owner, User user, params Entry[] entries)
    {
        var warnings = new List<string>();
        var refusal = Evaluate(Label, Path, isDirectory: true, owner, entries, user, Name, warnings);
        return (refusal, warnings);
    }

    private static Entry Allow(string sid, uint rights) => new(sid, rights, Allow: true, InheritOnly: false);

    // ---- The rules, on every OS ----

    [Fact]
    public void Owner_only_access_with_SYSTEM_and_Administrators_passes()
    {
        var (refusal, warnings) = Check(Me, Standard, Allow(Me, FullControl), Allow(LocalSystem, FullControl), Allow(Administrators, FullControl));

        Assert.Null(refusal);
        Assert.Empty(warnings);
    }

    [Theory]
    [InlineData(Users, ReadAndExecute, @"BUILTIN\Users")]
    [InlineData(AuthenticatedUsers, Modify, @"NT AUTHORITY\Authenticated Users")]
    [InlineData(Everyone, GenericRead, "Everyone")]
    [InlineData(Users, WriteData, @"BUILTIN\Users")]             // can add a file: plant one before No2SQL opens it
    [InlineData(Users, DeleteChild, @"BUILTIN\Users")]           // can delete, so replace, any file in it
    [InlineData(AuthenticatedUsers, WriteDac, @"NT AUTHORITY\Authenticated Users")]   // can grant itself read
    [InlineData(Everyone, GenericWrite, "Everyone")]
    [InlineData(Interactive, ReadAndExecute, @"NT AUTHORITY\INTERACTIVE")]
    public void A_directory_every_local_user_can_read_or_change_is_refused(string sid, uint rights, string name)
    {
        var (refusal, warnings) = Check(Me, Standard, Allow(Me, FullControl), Allow(sid, rights));

        Assert.Equal($"{Label} can be read or changed by {name}, so every user on this machine can read or replace it. Run: icacls \"{Path}\" /inheritance:r /grant:r \"*{Me}:(OI)(CI)F\" /remove:g *{sid}", refusal);
        Assert.Empty(warnings);
    }

    [Fact]
    public void A_refusal_names_every_entry_to_remove_and_carries_the_suffix()
    {
        var warnings = new List<string>();
        var refusal = Evaluate(@"The signing key file C:\no2sql\signing-keys.json", @"C:\no2sql\signing-keys.json", isDirectory: false, Me,
            [Allow(Me, FullControl), Allow(LocalService, ReadAndExecute), Allow(Everyone, ReadAndExecute), Allow(Everyone, Synchronize)],
            Standard, Name, warnings, ", then run 'No2SQL oauth revoke-all' because the key may have been copied or replaced.");

        Assert.Equal(
            $"The signing key file C:\\no2sql\\signing-keys.json can be read or changed by Everyone, so every user on this machine can read or replace it. Run: icacls \"C:\\no2sql\\signing-keys.json\" /inheritance:r /grant:r \"*{Me}:F\" /remove:g *{Everyone} *{LocalService}, then run 'No2SQL oauth revoke-all' because the key may have been copied or replaced.",
            refusal);
    }

    [Theory]
    [InlineData(LocalService, ReadAndExecute)]
    [InlineData(SomeoneElse, FullControl)]
    [InlineData(Users, WriteAttributes)]   // every local user, but neither reading nor changing the contents
    public void Access_by_anyone_else_is_a_warning(string sid, uint rights)
    {
        var (refusal, warnings) = Check(Me, Standard, Allow(Me, FullControl), Allow(sid, rights));

        Assert.Null(refusal);
        Assert.Equal($"{Label} can be accessed by {Name(sid)}. Run: icacls \"{Path}\" /inheritance:r /grant:r \"*{Me}:(OI)(CI)F\" /remove:g *{sid}", Assert.Single(warnings));
    }

    [Fact]
    public void Delete_child_counts_only_on_a_directory()
    {
        var warnings = new List<string>();
        var refusal = Evaluate(@"C:\no2sql\clients.json", @"C:\no2sql\clients.json", isDirectory: false, Me,
            [Allow(Me, FullControl), Allow(Users, DeleteChild)], Standard, Name, warnings);

        Assert.Null(refusal);
        Assert.StartsWith(@"C:\no2sql\clients.json can be accessed by BUILTIN\Users.", Assert.Single(warnings));
    }

    [Fact]
    public void Entries_that_do_not_grant_access_to_the_object_itself_are_ignored()
    {
        var (refusal, warnings) = Check(Me, Standard,
            Allow(Me, FullControl),
            new Entry(Users, ReadAndExecute, Allow: true, InheritOnly: true),     // applies to new children only
            new Entry(SomeoneElse, FullControl, Allow: false, InheritOnly: false), // a deny entry
            Allow(Everyone, Synchronize));                                         // nothing to read or change

        Assert.Null(refusal);
        Assert.Empty(warnings);
    }

    [Fact]
    public void Another_owner_is_a_warning()
    {
        var (refusal, warnings) = Check(SomeoneElse, Standard, Allow(Me, FullControl));

        Assert.Null(refusal);
        Assert.Equal($"{Label} is owned by PC\\guest, not by PC\\owner, the user running No2SQL. Run: icacls \"{Path}\" /setowner \"*{Me}\"", Assert.Single(warnings));
    }

    [Fact]
    public void The_Administrators_group_may_own_it_only_when_the_user_runs_elevated()
    {
        Assert.Empty(Check(Administrators, Elevated, Allow(Me, FullControl)).Warnings);
        Assert.Contains("is owned by S-1-5-32-544", Assert.Single(Check(Administrators, Standard, Allow(Me, FullControl)).Warnings));
    }

    [Fact]
    public void CREATOR_OWNER_counts_as_the_user_only_when_the_user_owns_it()
    {
        Assert.Empty(Check(Me, Standard, Allow(Me, FullControl), Allow(CreatorOwner, FullControl)).Warnings);

        var warnings = Check(SomeoneElse, Standard, Allow(Me, FullControl), Allow(CreatorOwner, FullControl)).Warnings;
        Assert.Equal(2, warnings.Count);
        Assert.Contains(warnings, w => w.Contains($"can be accessed by {CreatorOwner}."));
    }

    // ---- Real ACLs, on Windows ----

    private (HttpAuthOptions Auth, FakeTimeProvider Clock) Setup() =>
        (new HttpAuthOptions { Builtin = true, PublicUrl = new Uri(BuiltinAuthServer.PublicUrl), DataDirectory = _scratch, OwnerPassword = "Configured-Password-93" },
            new FakeTimeProvider(new DateTimeOffset(2026, 12, 25, 12, 0, 0, TimeSpan.Zero)));

    private static string? Prepare((HttpAuthOptions Auth, FakeTimeProvider Clock) setup, out List<string> warnings) =>
        OAuthServerSetup.Prepare(setup.Auth, setup.Clock, out _, out _, out _, out warnings);

    private (int ExitCode, string Error) Cli(params string[] args)
    {
        using var output = new StringWriter();
        using var error = new StringWriter();
        var code = OAuthCli.Run(args, name => name == HttpAuthOptions.DataDirectoryVariable ? _scratch : null, new FakeTimeProvider(), output, error);
        return (code, error.ToString());
    }

    private string DataFile(string name) => System.IO.Path.Combine(_scratch, name);

    [SupportedOSPlatform("windows")]
    private static void Grant(string path, WellKnownSidType who, FileSystemRights rights)
    {
        var sid = new SecurityIdentifier(who, null);
        if (Directory.Exists(path))
        {
            var directory = new DirectoryInfo(path);
            var security = directory.GetAccessControl();
            security.AddAccessRule(new FileSystemAccessRule(sid, rights, InheritanceFlags.ContainerInherit | InheritanceFlags.ObjectInherit, PropagationFlags.None, AccessControlType.Allow));
            directory.SetAccessControl(security);
        }
        else
        {
            var file = new FileInfo(path);
            var security = file.GetAccessControl();
            security.AddAccessRule(new FileSystemAccessRule(sid, rights, AccessControlType.Allow));
            file.SetAccessControl(security);
        }
    }

    [SupportedOSPlatform("windows")]
    private static string NameOf(WellKnownSidType who) => AccountName(new SecurityIdentifier(who, null).Value);

    [Fact]
    [SupportedOSPlatform("windows")]
    public void Windows_a_directory_No2SQL_created_passes_the_check_and_lock_is_checked_too()
    {
        Assert.SkipUnless(OperatingSystem.IsWindows(), "Windows ACLs.");
        var setup = Setup();

        Assert.Null(Prepare(setup, out var first));
        Assert.Empty(first);
        Assert.True(File.Exists(DataFile(".lock")), ".lock was not created");
        Assert.Null(Prepare(setup, out var second));
        Assert.Empty(second);
        Assert.Equal(0, Cli("list").ExitCode);
    }

    [Fact]
    [SupportedOSPlatform("windows")]
    public void Windows_start_up_and_the_oauth_commands_refuse_a_directory_Users_can_read()
    {
        Assert.SkipUnless(OperatingSystem.IsWindows(), "Windows ACLs.");
        var setup = Setup();
        Assert.Null(Prepare(setup, out _));
        Grant(_scratch, WellKnownSidType.BuiltinUsersSid, FileSystemRights.ReadAndExecute);

        var refusal = Prepare(setup, out _);

        Assert.StartsWith($"The data directory {_scratch} can be read or changed by {NameOf(WellKnownSidType.BuiltinUsersSid)}, so every user on this machine can read or replace it. Run: icacls \"{_scratch}\" /inheritance:r /grant:r \"*", refusal);
        Assert.EndsWith($"/remove:g *{Users}", refusal);
        var (exitCode, error) = Cli("list");
        Assert.Equal(1, exitCode);
        Assert.Contains(refusal!, error);
    }

    [Fact]
    [SupportedOSPlatform("windows")]
    public void Windows_start_up_refuses_a_signing_key_file_Everyone_can_read()
    {
        Assert.SkipUnless(OperatingSystem.IsWindows(), "Windows ACLs.");
        var setup = Setup();
        Assert.Null(Prepare(setup, out _));
        var keyFile = DataFile(OAuthDataDirectory.KeysFile);
        Grant(keyFile, WellKnownSidType.WorldSid, FileSystemRights.Read);

        var refusal = Prepare(setup, out _);

        Assert.StartsWith($"The signing key file {keyFile} can be read or changed by {NameOf(WellKnownSidType.WorldSid)}", refusal);
        Assert.EndsWith($"/remove:g *{Everyone}, then run 'No2SQL oauth revoke-all' because the key may have been copied or replaced.", refusal);
        Assert.Equal(1, Cli("rotate-keys").ExitCode);
    }

    [Fact]
    [SupportedOSPlatform("windows")]
    public void Windows_access_by_another_account_is_a_warning_and_reaches_lock_through_the_directory()
    {
        Assert.SkipUnless(OperatingSystem.IsWindows(), "Windows ACLs.");
        var setup = Setup();
        Assert.Null(Prepare(setup, out _));
        Grant(_scratch, WellKnownSidType.NetworkServiceSid, FileSystemRights.ReadAndExecute);
        Grant(DataFile(OAuthDataDirectory.KeysFile), WellKnownSidType.LocalServiceSid, FileSystemRights.Read);

        Assert.Null(Prepare(setup, out var warnings));

        var network = NameOf(WellKnownSidType.NetworkServiceSid);
        Assert.Equal(3, warnings.Count);
        Assert.Contains(warnings, w => w.StartsWith($"The data directory {_scratch} can be accessed by {network}. Run: icacls", StringComparison.Ordinal));
        Assert.Contains(warnings, w => w.StartsWith($"{DataFile(".lock")} can be accessed by {network}.", StringComparison.Ordinal));
        Assert.Contains(warnings, w => w.StartsWith($"The signing key file {DataFile(OAuthDataDirectory.KeysFile)} can be accessed by {NameOf(WellKnownSidType.LocalServiceSid)}.", StringComparison.Ordinal));

        var (exitCode, error) = Cli("list");
        Assert.Equal(0, exitCode);
        Assert.Equal(3, error.Split('\n').Count(line => line.StartsWith("[No2SQL] WARNING: ", StringComparison.Ordinal)));
    }

    // ---- The oauth commands on Unix ----

    [Fact]
    [UnsupportedOSPlatform("windows")]
    public void Unix_the_oauth_commands_refuse_a_signing_key_file_every_user_can_read_and_warn_about_looser_modes()
    {
        Assert.SkipWhen(OperatingSystem.IsWindows(), "Unix file modes.");
        var setup = Setup();
        Assert.Null(Prepare(setup, out _));
        var keyFile = DataFile(OAuthDataDirectory.KeysFile);
        const UnixFileMode ownerOnly = UnixFileMode.UserRead | UnixFileMode.UserWrite;
        File.SetUnixFileMode(keyFile, ownerOnly | UnixFileMode.GroupRead);

        var (warnExit, warnError) = Cli("list");
        Assert.Equal(0, warnExit);
        Assert.Contains($"[No2SQL] WARNING: {keyFile} can be read or changed by other users. Run: chmod 600", warnError);

        File.SetUnixFileMode(keyFile, ownerOnly | UnixFileMode.OtherRead);
        var (exitCode, error) = Cli("revoke-all");
        Assert.Equal(1, exitCode);
        Assert.Contains($"[No2SQL] The signing key file {keyFile} can be read or changed by every user on this machine.", error);

        File.SetUnixFileMode(keyFile, ownerOnly | UnixFileMode.OtherWrite);
        Assert.Contains($"[No2SQL] The signing key file {keyFile} can be read or changed by every user on this machine.", Cli("list").Error);
    }

    [Fact]
    [UnsupportedOSPlatform("windows")]
    public void Unix_start_up_and_the_oauth_commands_refuse_a_data_directory_every_user_can_change()
    {
        Assert.SkipWhen(OperatingSystem.IsWindows(), "Unix file modes.");
        var setup = Setup();
        Assert.Null(Prepare(setup, out _));
        const UnixFileMode ownerOnly = UnixFileMode.UserRead | UnixFileMode.UserWrite | UnixFileMode.UserExecute;
        File.SetUnixFileMode(_scratch, ownerOnly | UnixFileMode.OtherWrite | UnixFileMode.OtherExecute);

        try
        {
            var refusal = Prepare(setup, out _);

            Assert.Equal($"The data directory {_scratch} can be changed by every user on this machine. Run: chmod 700 '{_scratch}', then run 'No2SQL oauth revoke-all' because the key may have been replaced.", refusal);
            var (exitCode, error) = Cli("list");
            Assert.Equal(1, exitCode);
            Assert.Contains(refusal!, error);
        }
        finally
        {
            File.SetUnixFileMode(_scratch, ownerOnly);
        }
    }
}
