using System.ComponentModel;
using System.Runtime.InteropServices;
using System.Runtime.Versioning;
using System.Security.AccessControl;
using System.Security.Cryptography;
using System.Security.Principal;
using System.Text;
using Microsoft.Win32.SafeHandles;

namespace VaultDrop.Core.Files;

/// <summary>Creates a recovery-key file atomically with an owner-only Windows ACL.</summary>
[SupportedOSPlatform("windows")]
public static class RecoveryKeyExporter
{
    private const uint OpenExisting = 3;
    private const uint FileFlagBackupSemantics = 0x02000000;

    public static bool SupportsProtectedAcl(string path)
    {
        try
        {
            var fullPath = Path.GetFullPath(path);
            EnsureNoReparseTransitions(fullPath);
            var parent = FindExistingParent(fullPath);
            using var handle = OpenMetadataHandle(parent);
            return IsSupportedFileSystem(handle);
        }
        catch (Exception ex) when (ex is ArgumentException or IOException
                                   or InvalidOperationException or UnauthorizedAccessException
                                   or NotSupportedException or System.Security.SecurityException)
        {
            return false;
        }
    }

    /// <summary>
    /// Reserves a new, empty recovery-key file before the vault is created. The
    /// returned object holds that exact file open until its one-time contents
    /// have been durably committed or the reservation is abandoned.
    /// </summary>
    public static RecoveryKeyExportReservation ReserveOwnerOnly(string path)
    {
        ArgumentException.ThrowIfNullOrWhiteSpace(path);
        var fullPath = Path.GetFullPath(path);
        var parent = Path.GetDirectoryName(fullPath)
            ?? throw new ArgumentException("The recovery-key location is invalid.", nameof(path));

        EnsureNoReparseTransitions(fullPath);
        Directory.CreateDirectory(parent);
        EnsureNoReparseTransitions(fullPath);
        using (var parentHandle = OpenMetadataHandle(parent))
            EnsureSupportedFileSystem(parentHandle);

        var user = WindowsIdentity.GetCurrent().User
            ?? throw new InvalidOperationException("Windows could not identify the current user.");
        var expectedSecurity = CreateOwnerOnlySecurity(user);
        FileStream? stream = null;
        try
        {
            stream = new FileInfo(fullPath).Create(
                FileMode.CreateNew, FileSystemRights.FullControl, FileShare.None, 4096,
                FileOptions.Asynchronous | FileOptions.WriteThrough, expectedSecurity);
            EnsureNoReparseTransitions(fullPath);
            EnsureSupportedFileSystem(stream.SafeFileHandle);
            EnforceExactOwnerOnlyAcl(stream, user);
            var identity = FileSystemIdentity.FromHandle(stream.SafeFileHandle, fullPath);
            EnsurePathStillNamesReservation(fullPath, identity);
            return new RecoveryKeyExportReservation(fullPath, stream, user, identity);
        }
        catch
        {
            if (stream is not null)
            {
                try { MarkDeleteOnClose(stream); } catch { }
                stream.Dispose();
            }
            throw;
        }
    }

    public static async Task WriteOwnerOnlyAsync(string path, string contents,
        CancellationToken cancellationToken = default)
    {
        ArgumentNullException.ThrowIfNull(contents);
        using var reservation = ReserveOwnerOnly(path);
        await reservation.CommitAsync(contents, cancellationToken);
    }

    private static FileSecurity CreateOwnerOnlySecurity(SecurityIdentifier user)
    {
        var security = new FileSecurity();
        security.SetAccessRuleProtection(isProtected: true, preserveInheritance: false);
        security.SetOwner(user);
        security.AddAccessRule(new FileSystemAccessRule(user, FileSystemRights.FullControl,
            AccessControlType.Allow));
        security.AddAccessRule(new FileSystemAccessRule(
            new SecurityIdentifier(WellKnownSidType.LocalSystemSid, null),
            FileSystemRights.FullControl, AccessControlType.Allow));
        return security;
    }

    internal static void EnforceExactOwnerOnlyAcl(FileStream stream, SecurityIdentifier user)
    {
        stream.SetAccessControl(CreateOwnerOnlySecurity(user));
        var actual = stream.GetAccessControl();
        var owner = actual.GetOwner(typeof(SecurityIdentifier)) as SecurityIdentifier;
        var rules = actual.GetAccessRules(includeExplicit: true, includeInherited: true,
            targetType: typeof(SecurityIdentifier)).Cast<FileSystemAccessRule>().ToArray();
        var system = new SecurityIdentifier(WellKnownSidType.LocalSystemSid, null);
        if (owner is null || !user.Equals(owner)
            || !actual.AreAccessRulesProtected
            || rules.Length != 2
            || !rules.Any(rule => IsExactFullControlRule(rule, user))
            || !rules.Any(rule => IsExactFullControlRule(rule, system)))
            throw new InvalidOperationException(
                "Windows did not retain the required owner-only permissions on the recovery-key file.");
    }

    private static bool IsExactFullControlRule(FileSystemAccessRule rule,
        SecurityIdentifier expectedSid) =>
        rule.IdentityReference.Equals(expectedSid)
        && rule.AccessControlType == AccessControlType.Allow
        && rule.FileSystemRights == FileSystemRights.FullControl
        && rule.InheritanceFlags == InheritanceFlags.None
        && rule.PropagationFlags == PropagationFlags.None
        && !rule.IsInherited;

    internal static void EnsurePathStillNamesReservation(string path,
        FileSystemIdentity expectedIdentity)
    {
        if (!FileSystemIdentity.TryFromPath(path, out var actualIdentity)
            || actualIdentity != expectedIdentity)
            throw new IOException(
                "The recovery-key destination changed while it was being secured. Choose the location again.");
    }

    internal static void MarkDeleteOnClose(FileStream stream)
    {
        var disposition = new FileDispositionInfo { DeleteFile = true };
        if (!SetFileInformationByHandle(stream.SafeFileHandle,
                FileInfoByHandleClass.FileDispositionInfo, ref disposition,
                (uint)Marshal.SizeOf<FileDispositionInfo>()))
            throw new IOException("Windows could not remove the unused recovery-key reservation.",
                new Win32Exception(Marshal.GetLastWin32Error()));
    }

    private static string FindExistingParent(string fullPath)
    {
        var current = File.Exists(fullPath) ? fullPath : Path.GetDirectoryName(fullPath);
        while (!string.IsNullOrEmpty(current)
               && !File.Exists(current) && !Directory.Exists(current))
            current = Path.GetDirectoryName(current);
        return current ?? throw new DirectoryNotFoundException(
            "The recovery-key destination has no accessible parent directory.");
    }

    private static void EnsureNoReparseTransitions(string fullPath)
    {
        var root = Path.GetPathRoot(fullPath)
            ?? throw new ArgumentException("The recovery-key location has no filesystem root.", nameof(fullPath));
        var current = root;
        CheckExistingComponent(current);
        foreach (var component in fullPath[root.Length..].Split(
                     [Path.DirectorySeparatorChar, Path.AltDirectorySeparatorChar],
                     StringSplitOptions.RemoveEmptyEntries))
        {
            current = Path.Combine(current, component);
            if (!CheckExistingComponent(current)) break;
        }
    }

    private static bool CheckExistingComponent(string path)
    {
        FileAttributes attributes;
        try { attributes = File.GetAttributes(path); }
        catch (Exception ex) when (ex is FileNotFoundException or DirectoryNotFoundException)
        {
            return false;
        }

        if ((attributes & FileAttributes.ReparsePoint) != 0)
            throw new InvalidOperationException(
                "The recovery-key path cannot pass through a symbolic link, junction, or volume mount point.");
        return true;
    }

    private static SafeFileHandle OpenMetadataHandle(string path)
    {
        var handle = CreateFile(path, 0, FileShare.ReadWrite | FileShare.Delete,
            IntPtr.Zero, OpenExisting, FileFlagBackupSemantics, IntPtr.Zero);
        if (!handle.IsInvalid) return handle;
        var error = Marshal.GetLastWin32Error();
        handle.Dispose();
        throw new IOException("Windows could not inspect the recovery-key destination.",
            new Win32Exception(error));
    }

    private static bool IsSupportedFileSystem(SafeFileHandle handle)
    {
        var fileSystemName = new StringBuilder(32);
        if (!GetVolumeInformationByHandle(handle, null, 0, out _, out _, out _,
                fileSystemName, (uint)fileSystemName.Capacity))
        {
            var error = Marshal.GetLastWin32Error();
            throw new IOException("Windows could not verify the recovery-key volume.",
                new Win32Exception(error));
        }
        return fileSystemName.ToString().Equals("NTFS", StringComparison.OrdinalIgnoreCase)
            || fileSystemName.ToString().Equals("ReFS", StringComparison.OrdinalIgnoreCase);
    }

    private static void EnsureSupportedFileSystem(SafeFileHandle handle)
    {
        if (!IsSupportedFileSystem(handle))
            throw new InvalidOperationException(
                "Choose an NTFS or ReFS location so Windows can restrict the recovery-key file to your account.");
    }

    private enum FileInfoByHandleClass
    {
        FileDispositionInfo = 4,
    }

    [StructLayout(LayoutKind.Sequential)]
    private struct FileDispositionInfo
    {
        [MarshalAs(UnmanagedType.Bool)]
        public bool DeleteFile;
    }

    [DllImport("kernel32.dll", EntryPoint = "CreateFileW", CharSet = CharSet.Unicode,
        SetLastError = true)]
    private static extern SafeFileHandle CreateFile(
        string fileName,
        uint desiredAccess,
        FileShare shareMode,
        IntPtr securityAttributes,
        uint creationDisposition,
        uint flagsAndAttributes,
        IntPtr templateFile);

    [DllImport("kernel32.dll", EntryPoint = "GetVolumeInformationByHandleW",
        CharSet = CharSet.Unicode, SetLastError = true)]
    [return: MarshalAs(UnmanagedType.Bool)]
    private static extern bool GetVolumeInformationByHandle(
        SafeFileHandle file,
        StringBuilder? volumeNameBuffer,
        uint volumeNameSize,
        out uint volumeSerialNumber,
        out uint maximumComponentLength,
        out uint fileSystemFlags,
        StringBuilder fileSystemNameBuffer,
        uint fileSystemNameSize);

    [DllImport("kernel32.dll", SetLastError = true)]
    [return: MarshalAs(UnmanagedType.Bool)]
    private static extern bool SetFileInformationByHandle(
        SafeFileHandle file,
        FileInfoByHandleClass fileInformationClass,
        ref FileDispositionInfo fileInformation,
        uint bufferSize);
}

/// <summary>A held, never-overwriting destination for one recovery-key export.</summary>
[SupportedOSPlatform("windows")]
public sealed class RecoveryKeyExportReservation : IDisposable, IAsyncDisposable
{
    private readonly string _path;
    private readonly SecurityIdentifier _user;
    private readonly FileSystemIdentity _identity;
    private FileStream? _stream;
    private bool _committed;

    internal RecoveryKeyExportReservation(string path, FileStream stream,
        SecurityIdentifier user, FileSystemIdentity identity) =>
        (_path, _stream, _user, _identity) = (path, stream, user, identity);

    public async Task CommitAsync(string contents, CancellationToken cancellationToken = default)
    {
        ArgumentNullException.ThrowIfNull(contents);
        var stream = _stream ?? throw new ObjectDisposedException(nameof(RecoveryKeyExportReservation));
        if (_committed) throw new InvalidOperationException("The recovery-key export is already complete.");

        byte[]? bytes = null;
        try
        {
            cancellationToken.ThrowIfCancellationRequested();
            RecoveryKeyExporter.EnsurePathStillNamesReservation(_path, _identity);
            RecoveryKeyExporter.EnforceExactOwnerOnlyAcl(stream, _user);
            bytes = Encoding.UTF8.GetBytes(contents);
            stream.Position = 0;
            stream.SetLength(0);
            await stream.WriteAsync(bytes, cancellationToken);
            await stream.FlushAsync(cancellationToken);
            stream.Flush(flushToDisk: true);
            RecoveryKeyExporter.EnforceExactOwnerOnlyAcl(stream, _user);
            RecoveryKeyExporter.EnsurePathStillNamesReservation(_path, _identity);
            _committed = true;
        }
        catch
        {
            try
            {
                stream.Position = 0;
                stream.SetLength(0);
                stream.Flush(flushToDisk: true);
            }
            catch { }
            throw;
        }
        finally
        {
            if (bytes is not null) CryptographicOperations.ZeroMemory(bytes);
        }
    }

    public void Dispose()
    {
        var stream = Interlocked.Exchange(ref _stream, null);
        if (stream is null) return;
        if (!_committed)
            try { RecoveryKeyExporter.MarkDeleteOnClose(stream); } catch { }
        stream.Dispose();
    }

    public ValueTask DisposeAsync()
    {
        Dispose();
        return ValueTask.CompletedTask;
    }
}
