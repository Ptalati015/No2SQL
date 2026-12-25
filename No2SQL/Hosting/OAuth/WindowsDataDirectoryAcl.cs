using System.Runtime.Versioning;
using System.Security.AccessControl;
using System.Security.Principal;

namespace No2SQL.Hosting.OAuth;

/// <summary>
/// The Windows half of <see cref="OAuthDataDirectory.CheckPermissions"/> (threat model R25, 1.2.1 R1-3): reads the
/// owner and the DACL of the data directory and of each file No2SQL keeps in it, <c>.lock</c> included (it is
/// created with the directory's inherited ACL, not owner-only).
/// <list type="bullet">
/// <item>Refuses when Everyone, Users, Authenticated Users or INTERACTIVE (every user logged on at the console or by remote desktop) can read or change the directory or one of the files.</item>
/// <item>Warns when anyone else other than the current user, SYSTEM or Administrators has any access, and when
/// the owner is not the current user.</item>
/// </list>
/// Only allow entries that apply to the object itself count; deny entries are not subtracted, so an allow entry
/// that a deny entry cancels is still reported. The decision is made by <see cref="Evaluate"/> on plain SID
/// strings, so it can be tested on every OS; reading the ACL needs Windows.
/// </summary>
internal static class WindowsDataDirectoryAcl
{
    public const string Everyone = "S-1-1-0";
    public const string AuthenticatedUsers = "S-1-5-11";
    public const string Interactive = "S-1-5-4";
    public const string LocalSystem = "S-1-5-18";
    public const string Administrators = "S-1-5-32-544";
    public const string Users = "S-1-5-32-545";
    private const string CreatorOwner = "S-1-3-0";
    private const string OwnerRights = "S-1-3-4";

    private static readonly HashSet<string> EveryLocalUser = new(StringComparer.OrdinalIgnoreCase) { Everyone, Users, AuthenticatedUsers, Interactive };

    // Rights that let a holder read the contents or replace them (or grant itself that), refused for every
    // local user: FILE_READ_DATA (list), FILE_WRITE_DATA (add a file), FILE_APPEND_DATA (add a directory),
    // DELETE, WRITE_DAC, WRITE_OWNER and the generic read, write and all rights. On a directory also
    // FILE_DELETE_CHILD (0x40), which lets the holder delete and so replace any file in it. Attributes,
    // extended attributes, execute and SYNCHRONIZE stay a warning.
    private const uint ReadOrChange = 0x1 | 0x2 | 0x4 | 0x10000 | 0x40000 | 0x80000 | 0x80000000 | 0x40000000 | 0x10000000;
    private const uint DeleteChild = 0x40;

    // SYNCHRONIZE alone lets a holder wait on a handle it already has, nothing more.
    private const uint Synchronize = 0x100000;

    /// <summary>One access control entry: the trustee's SID, its access mask, and whether it applies to this object.</summary>
    public readonly record struct Entry(string Sid, uint Rights, bool Allow, bool InheritOnly);

    /// <summary>The user running No2SQL: its SID and the groups enabled in its token.</summary>
    public sealed record User(string Sid, IReadOnlySet<string> Groups);

    /// <summary>
    /// Checks one object and adds what it finds to <paramref name="warnings"/>. Returns the refusal, or null.
    /// </summary>
    /// <param name="label">How the message names the object, such as <c>The data directory C:\data</c>.</param>
    /// <param name="path">The path, for the <c>icacls</c> command in the message.</param>
    /// <param name="isDirectory">A directory gets an inheritable grant in the suggested command.</param>
    /// <param name="ownerSid">The owner's SID, or null when it could not be read.</param>
    /// <param name="refusalSuffix">Appended to a refusal, such as the advice to revoke every token.</param>
    /// <param name="name">Turns a SID into the account name for the message.</param>
    public static string? Evaluate(
        string label, string path, bool isDirectory, string? ownerSid, IEnumerable<Entry> entries, User user,
        Func<string, string> name, List<string> warnings, string refusalSuffix = "")
    {
        if (ownerSid is not null && !IsCurrentUserOrItsAdministrators(ownerSid, user))
        {
            warnings.Add($"{label} is owned by {name(ownerSid)}, not by {name(user.Sid)}, the user running No2SQL. Run: icacls \"{path}\" /setowner \"*{user.Sid}\"");
        }

        var refusedFor = new List<string>();
        var others = new List<string>();
        foreach (var entry in entries)
        {
            if (!entry.Allow || entry.InheritOnly || (entry.Rights & ~Synchronize) == 0 || IsAllowed(entry.Sid, ownerSid, user))
            {
                continue;
            }

            var refused = ReadOrChange | (isDirectory ? DeleteChild : 0);
            var target = EveryLocalUser.Contains(entry.Sid) && (entry.Rights & refused) != 0 ? refusedFor : others;
            if (!target.Contains(entry.Sid, StringComparer.OrdinalIgnoreCase))
            {
                target.Add(entry.Sid);
            }
        }

        others.RemoveAll(sid => refusedFor.Contains(sid, StringComparer.OrdinalIgnoreCase));
        if (refusedFor.Count == 0 && others.Count == 0)
        {
            return null;
        }

        var fix = FixCommand(path, isDirectory, user, [.. refusedFor, .. others]);
        if (refusedFor.Count > 0)
        {
            return $"{label} can be read or changed by {Names(refusedFor, name)}, so every user on this machine can read or replace it. Run: {fix}{refusalSuffix}";
        }

        warnings.Add($"{label} can be accessed by {Names(others, name)}. Run: {fix}");
        return null;
    }

    // Owner-only access, as No2SQL creates it: inheritance off, full control for the user, the others removed.
    private static string FixCommand(string path, bool isDirectory, User user, IEnumerable<string> remove) =>
        $"icacls \"{path}\" /inheritance:r /grant:r \"*{user.Sid}:{(isDirectory ? "(OI)(CI)F" : "F")}\" /remove:g {string.Join(' ', remove.Select(sid => "*" + sid))}";

    private static string Names(IEnumerable<string> sids, Func<string, string> name) => string.Join(", ", sids.Select(name));

    private static bool IsCurrentUserOrItsAdministrators(string sid, User user) =>
        string.Equals(sid, user.Sid, StringComparison.OrdinalIgnoreCase)

        // An elevated administrator's new files can be owned by the Administrators group instead of the user.
        || (string.Equals(sid, Administrators, StringComparison.OrdinalIgnoreCase) && user.Groups.Contains(Administrators));

    private static bool IsAllowed(string sid, string? ownerSid, User user) =>
        string.Equals(sid, user.Sid, StringComparison.OrdinalIgnoreCase)
        || string.Equals(sid, LocalSystem, StringComparison.OrdinalIgnoreCase)
        || string.Equals(sid, Administrators, StringComparison.OrdinalIgnoreCase)

        // CREATOR OWNER and OWNER RIGHTS stand for the owner; an owner that is someone else is warned about above.
        || ((string.Equals(sid, CreatorOwner, StringComparison.OrdinalIgnoreCase) || string.Equals(sid, OwnerRights, StringComparison.OrdinalIgnoreCase))
            && ownerSid is not null && IsCurrentUserOrItsAdministrators(ownerSid, user));

    /// <summary>The current user's SID and enabled groups.</summary>
    [SupportedOSPlatform("windows")]
    public static User CurrentUser()
    {
        using var identity = WindowsIdentity.GetCurrent();
        var groups = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
        foreach (var group in identity.Groups ?? [])
        {
            groups.Add(group.Value);
        }

        return new User(identity.User!.Value, groups);
    }

    /// <summary>Reads the owner and the access entries of a file or directory.</summary>
    /// <exception cref="UnauthorizedAccessException">The ACL cannot be read.</exception>
    [SupportedOSPlatform("windows")]
    public static (string? OwnerSid, List<Entry> Entries) Read(string path, bool isDirectory)
    {
        const AccessControlSections sections = AccessControlSections.Access | AccessControlSections.Owner;
        FileSystemSecurity security = isDirectory
            ? new DirectoryInfo(path).GetAccessControl(sections)
            : new FileInfo(path).GetAccessControl(sections);
        var entries = security.GetAccessRules(includeExplicit: true, includeInherited: true, typeof(SecurityIdentifier))
            .Cast<FileSystemAccessRule>()
            .Select(rule => new Entry(
                rule.IdentityReference.Value,
                unchecked((uint)rule.FileSystemRights),
                rule.AccessControlType == AccessControlType.Allow,
                rule.PropagationFlags.HasFlag(PropagationFlags.InheritOnly)))
            .ToList();
        return (security.GetOwner(typeof(SecurityIdentifier))?.Value, entries);
    }

    /// <summary>The account name of a SID, such as <c>BUILTIN\Users</c>, or the SID when it has none.</summary>
    [SupportedOSPlatform("windows")]
    public static string AccountName(string sid)
    {
        try
        {
            return new SecurityIdentifier(sid).Translate(typeof(NTAccount)).Value;
        }
        catch (SystemException)
        {
            // IdentityNotMappedException (a deleted account) or a Win32 error from the lookup.
            return sid;
        }
    }
}
