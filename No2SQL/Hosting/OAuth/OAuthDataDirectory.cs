using System.Security.AccessControl;
using System.Security.Principal;
using System.Text.Json;

namespace No2SQL.Hosting.OAuth;

/// <summary>
/// The built-in authorization server's data directory (<c>NO2SQL_DATA_DIR</c>): the signing keys, the
/// client registrations and the refresh-token hashes (threat model R25, R26).
/// <list type="bullet">
/// <item>The directory is created owner-only (0700, or a protected DACL for the current user on Windows),
/// and every file is written owner-only (0600) through a temporary file and a rename, so a crash leaves
/// either the old or the new file.</item>
/// <item>The server and the <c>No2SQL oauth</c> commands change the same files, so every
/// read-modify-write holds an exclusive lock on <c>.lock</c> in the directory.</item>
/// </list>
/// </summary>
internal sealed class OAuthDataDirectory
{
    public const string KeysFile = "signing-keys.json";
    public const string ClientsFile = "clients.json";
    public const string GrantsFile = "refresh-tokens.json";
    public const string OwnerPasswordFile = "owner-password.json";
    private const string LockFile = ".lock";
    private const UnixFileMode OwnerReadWrite = UnixFileMode.UserRead | UnixFileMode.UserWrite;

    private static readonly JsonSerializerOptions Json = new() { WriteIndented = true };

    private static readonly TimeSpan LockTimeout = TimeSpan.FromSeconds(10);

    // Serialises lock holders inside one process; the file lock serialises processes.
    private readonly SemaphoreSlim _processLock = new(1, 1);

    public OAuthDataDirectory(string path)
    {
        Path = System.IO.Path.GetFullPath(path);
    }

    /// <summary>The absolute path of the directory.</summary>
    public string Path { get; }

    public string File(string name) => System.IO.Path.Combine(Path, name);

    /// <summary>Creates the directory owner-only if it does not exist.</summary>
    /// <exception cref="IOException">The directory cannot be created.</exception>
    public void EnsureExists()
    {
        if (Directory.Exists(Path))
        {
            return;
        }

        if (OperatingSystem.IsWindows())
        {
            new DirectoryInfo(Path).Create(OwnerOnlyDirectorySecurity());
        }
        else
        {
            Directory.CreateDirectory(Path, UnixFileMode.UserRead | UnixFileMode.UserWrite | UnixFileMode.UserExecute);

            // CreateDirectory applies the umask; set the mode explicitly so it is exactly 0700.
            System.IO.File.SetUnixFileMode(Path, UnixFileMode.UserRead | UnixFileMode.UserWrite | UnixFileMode.UserExecute);
        }
    }

    /// <summary>
    /// Checks that files can be created in the directory, by creating and deleting one. Every sign-in writes
    /// here, so the server finds this out at start-up and not at the first sign-in.
    /// </summary>
    /// <exception cref="OAuthDataException">The directory cannot be written.</exception>
    public void EnsureWritable()
    {
        var probe = File($".write-check.{Guid.NewGuid():N}.tmp");
        try
        {
            CreateOwnerOnly(probe).Dispose();
        }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException)
        {
            throw new OAuthDataException($"Cannot write to the data directory {Path} ({ex.GetType().Name}).");
        }

        TryDelete(probe);
    }

    /// <summary>
    /// Problems with the permissions of the directory and its files: warnings to log, and a refusal when
    /// every local user can read or replace what it protects. On Unix the refusal is for a signing key file
    /// that others can read or write, or a directory that others can write; on Windows it is for a directory
    /// or file that Everyone, Users, Authenticated Users or INTERACTIVE can read or change (see <see cref="WindowsDataDirectoryAcl"/>).
    /// </summary>
    public (List<string> Warnings, string? Refusal) CheckPermissions()
    {
        var warnings = new List<string>();
        if (!Directory.Exists(Path))
        {
            return (warnings, null);
        }

        if (OperatingSystem.IsWindows())
        {
            return (warnings, CheckWindowsAcls(warnings));
        }

        const UnixFileMode groupOrOther = UnixFileMode.GroupRead | UnixFileMode.GroupWrite | UnixFileMode.GroupExecute
            | UnixFileMode.OtherRead | UnixFileMode.OtherWrite | UnixFileMode.OtherExecute;

        var directoryMode = System.IO.File.GetUnixFileMode(Path);
        if ((directoryMode & UnixFileMode.OtherWrite) != 0)
        {
            // Anyone could replace the files in it, the signing key included.
            return (warnings, $"The data directory {Path} can be changed by every user on this machine. Run: chmod 700 '{Path}', then run 'No2SQL oauth revoke-all' because the key may have been replaced.");
        }

        if ((directoryMode & groupOrOther) != 0)
        {
            warnings.Add($"The data directory {Path} can be accessed by other users. Run: chmod 700 '{Path}'");
        }

        foreach (var name in new[] { KeysFile, ClientsFile, GrantsFile, OwnerPasswordFile })
        {
            var file = File(name);
            if (!System.IO.File.Exists(file))
            {
                continue;
            }

            var mode = System.IO.File.GetUnixFileMode(file);
            if (name == KeysFile && (mode & (UnixFileMode.OtherRead | UnixFileMode.OtherWrite)) != 0)
            {
                return (warnings, $"The signing key file {file} can be read or changed by every user on this machine. Run: chmod 600 '{file}', then run 'No2SQL oauth revoke-all' because the key may have been copied or replaced.");
            }

            if ((mode & groupOrOther) != 0)
            {
                warnings.Add($"{file} can be read or changed by other users. Run: chmod 600 '{file}'");
            }
        }

        return (warnings, null);
    }

    [System.Runtime.Versioning.SupportedOSPlatform("windows")]
    private string? CheckWindowsAcls(List<string> warnings)
    {
        var user = WindowsDataDirectoryAcl.CurrentUser();
        var objects = new List<(string Label, string Path, bool IsDirectory, string Suffix)>
        {
            ($"The data directory {Path}", Path, true, ""),
        };
        foreach (var name in new[] { KeysFile, ClientsFile, GrantsFile, OwnerPasswordFile, LockFile })
        {
            var file = File(name);
            if (System.IO.File.Exists(file))
            {
                objects.Add(name == KeysFile
                    ? ($"The signing key file {file}", file, false, ", then run 'No2SQL oauth revoke-all' because the key may have been copied or replaced.")
                    : (file, file, false, ""));
            }
        }

        foreach (var (label, path, isDirectory, suffix) in objects)
        {
            string? owner;
            List<WindowsDataDirectoryAcl.Entry> entries;
            try
            {
                (owner, entries) = WindowsDataDirectoryAcl.Read(path, isDirectory);
            }
            catch (Exception ex) when (ex is IOException or UnauthorizedAccessException)
            {
                warnings.Add($"Cannot read the permissions of {path} ({ex.GetType().Name}), so they were not checked.");
                continue;
            }

            if (WindowsDataDirectoryAcl.Evaluate(label, path, isDirectory, owner, entries, user, WindowsDataDirectoryAcl.AccountName, warnings, suffix) is { } refusal)
            {
                return refusal;
            }
        }

        return null;
    }

    /// <summary>Last write time and length of a file, or null when it does not exist. Used to notice changes made by another process.</summary>
    public (DateTime, long)? Stamp(string name)
    {
        var info = new FileInfo(File(name));
        return info.Exists ? (info.LastWriteTimeUtc, info.Length) : null;
    }

    /// <summary>Reads a JSON file, or returns null when it does not exist.</summary>
    /// <exception cref="OAuthDataException">The file exists but cannot be read or parsed.</exception>
    public T? Read<T>(string name) where T : class
    {
        var path = File(name);
        try
        {
            using var stream = new FileStream(path, FileMode.Open, FileAccess.Read, FileShare.ReadWrite | FileShare.Delete);
            return JsonSerializer.Deserialize<T>(stream, Json) ?? throw new OAuthDataException($"{path} is empty.");
        }
        catch (FileNotFoundException)
        {
            return null;
        }
        catch (DirectoryNotFoundException)
        {
            return null;
        }
        catch (Exception ex) when (ex is JsonException or NotSupportedException)
        {
            throw new OAuthDataException($"{path} is not valid JSON for No2SQL.");
        }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException)
        {
            throw new OAuthDataException($"{path} cannot be read ({ex.GetType().Name}).");
        }
    }

    /// <summary>Writes a JSON file owner-only, atomically (temporary file, then rename over the old one).</summary>
    public void Write<T>(string name, T value)
    {
        var path = File(name);
        var temp = File($".{name}.{Guid.NewGuid():N}.tmp");
        try
        {
            using (var stream = CreateOwnerOnly(temp))
            {
                JsonSerializer.Serialize(stream, value, Json);
                stream.Flush(flushToDisk: true);
            }

            System.IO.File.Move(temp, path, overwrite: true);
        }
        catch
        {
            TryDelete(temp);
            throw;
        }
    }

    /// <summary>Runs <paramref name="action"/> while holding the directory lock.</summary>
    /// <exception cref="OAuthDataException">The lock could not be taken in time, or the directory cannot be written.</exception>
    public T WithLock<T>(Func<T> action)
    {
        if (!_processLock.Wait(LockTimeout))
        {
            throw new OAuthDataException($"Timed out waiting for the lock on {Path}.");
        }

        try
        {
            using var fileLock = AcquireFileLock();
            return action();
        }
        finally
        {
            _processLock.Release();
        }
    }

    public void WithLock(Action action) => WithLock(() =>
    {
        action();
        return true;
    });

    private FileStream AcquireFileLock()
    {
        var path = File(LockFile);
        var deadline = DateTime.UtcNow + LockTimeout;
        var writableChecked = false;
        while (true)
        {
            try
            {
                // FileShare.None takes an exclusive advisory lock (flock) on Unix and a sharing lock on Windows.
                if (OperatingSystem.IsWindows())
                {
                    return new FileStream(path, FileMode.OpenOrCreate, FileAccess.ReadWrite, FileShare.None);
                }

                var stream = new FileStream(path, new FileStreamOptions
                {
                    Mode = FileMode.OpenOrCreate,
                    Access = FileAccess.ReadWrite,
                    Share = FileShare.None,
                    UnixCreateMode = OwnerReadWrite,
                });

                // Exactly 0600 whatever the umask took away, or the next open for writing would be refused.
                if (System.IO.File.GetUnixFileMode(stream.SafeFileHandle) != OwnerReadWrite)
                {
                    System.IO.File.SetUnixFileMode(stream.SafeFileHandle, OwnerReadWrite);
                }

                return stream;
            }
            catch (UnauthorizedAccessException)
            {
                throw new OAuthDataException($"Cannot write to {Path}.");
            }
            catch (DirectoryNotFoundException)
            {
                throw new OAuthDataException($"The data directory {Path} does not exist.");
            }
            catch (IOException) when (DateTime.UtcNow < deadline)
            {
                // Usually another process holds the lock, and waiting helps. A directory that cannot be
                // written (a read-only file system, a full disk) fails the same way and waiting does not
                // help: find that out once, and say so now instead of after the whole timeout.
                if (!writableChecked)
                {
                    writableChecked = true;
                    EnsureWritable();
                }

                Thread.Sleep(20);
            }
            catch (IOException ex)
            {
                throw new OAuthDataException($"Timed out waiting for the lock on {Path} ({ex.GetType().Name}).");
            }
        }
    }

    private static FileStream CreateOwnerOnly(string path)
    {
        if (OperatingSystem.IsWindows())
        {
            return new FileInfo(path).Create(FileMode.CreateNew, FileSystemRights.FullControl, FileShare.None, 4096, FileOptions.None, OwnerOnlyFileSecurity());
        }

        var stream = new FileStream(path, new FileStreamOptions
        {
            Mode = FileMode.CreateNew,
            Access = FileAccess.Write,
            Share = FileShare.None,
            UnixCreateMode = OwnerReadWrite,
        });

        // The create mode is filtered by the umask (which can only take bits away); set it so it is exactly 0600.
        System.IO.File.SetUnixFileMode(stream.SafeFileHandle, OwnerReadWrite);
        return stream;
    }

    private static void TryDelete(string path)
    {
        try
        {
            System.IO.File.Delete(path);
        }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException)
        {
            // Nothing to add: the original exception is the one that matters.
        }
    }

    [System.Runtime.Versioning.SupportedOSPlatform("windows")]
    private static DirectorySecurity OwnerOnlyDirectorySecurity()
    {
        var security = new DirectorySecurity();
        security.SetAccessRuleProtection(isProtected: true, preserveInheritance: false);
        security.AddAccessRule(new FileSystemAccessRule(
            WindowsIdentity.GetCurrent().User!, FileSystemRights.FullControl,
            InheritanceFlags.ContainerInherit | InheritanceFlags.ObjectInherit, PropagationFlags.None, AccessControlType.Allow));
        return security;
    }

    [System.Runtime.Versioning.SupportedOSPlatform("windows")]
    private static FileSecurity OwnerOnlyFileSecurity()
    {
        var security = new FileSecurity();
        security.SetAccessRuleProtection(isProtected: true, preserveInheritance: false);
        security.AddAccessRule(new FileSystemAccessRule(WindowsIdentity.GetCurrent().User!, FileSystemRights.FullControl, AccessControlType.Allow));
        return security;
    }
}

/// <summary>A data-directory file is missing, unreadable or corrupt. The message names the path, never a value.</summary>
internal sealed class OAuthDataException(string message) : Exception(message);
