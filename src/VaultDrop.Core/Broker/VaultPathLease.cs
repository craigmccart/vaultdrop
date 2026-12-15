using System.ComponentModel;
using System.Runtime.InteropServices;
using Microsoft.Win32.SafeHandles;
using VaultDrop.Core.Engine;

namespace VaultDrop.Core.Broker;

/// <summary>
/// Pins the vault folder, each ancestor Windows allows us to open, and the VHDX
/// when it exists for the lifetime of a privileged operation. The handles
/// deliberately omit delete sharing; a pinned descendant also prevents a busy
/// operating-system ancestor from being renamed over it.
/// </summary>
internal sealed class VaultPathLease : IDisposable
{
    private const uint FileFlagBackupSemantics = 0x02000000;
    private const uint FileFlagOpenReparsePoint = 0x00200000;
    private const uint GenericRead = 0x80000000;
    private const int ErrorFileNotFound = 2;
    private const int ErrorAccessDenied = 5;
    private const int ErrorSharingViolation = 32;
    private readonly List<SafeFileHandle> _handles;
    private readonly FileIdentity? _fileIdentity;

    private VaultPathLease(string path, List<SafeFileHandle> handles, bool fileExists,
        FileIdentity? fileIdentity)
    {
        FullPath = path;
        _handles = handles;
        FileExists = fileExists;
        _fileIdentity = fileIdentity;
    }

    public string FullPath { get; }
    public bool FileExists { get; }

    public static VaultPathLease Acquire(string path, bool requireExistingFile)
    {
        var fullPath = VaultPathPolicy.Validate(path);
        var root = Path.GetPathRoot(fullPath)
            ?? throw InvalidPath("Windows could not identify the vault drive.");
        var parent = Path.GetDirectoryName(fullPath)
            ?? throw InvalidPath("Windows could not identify the vault folder.");
        var handles = new List<SafeFileHandle>();

        try
        {
            var rootWithoutSeparator = Path.TrimEndingDirectorySeparator(root);
            var current = parent;
            var immediateParent = true;
            while (!string.Equals(Path.TrimEndingDirectorySeparator(current), rootWithoutSeparator,
                       StringComparison.OrdinalIgnoreCase))
            {
                var handle = TryOpen(current, out var directoryError);
                if (handle is null)
                {
                    // Profile and other operating-system anchors can already
                    // have incompatible handles. Pinning starts at the vault
                    // folder and walks upwards; once a lower descendant is
                    // pinned, Windows will not rename an ancestor over it.
                    if (!immediateParent
                        && directoryError is ErrorAccessDenied or ErrorSharingViolation)
                        break;
                    throw InvalidPath(DescribeOpenFailure(current, directoryError));
                }

                try { ValidateHandle(handle, current, expectDirectory: true); }
                catch
                {
                    handle.Dispose();
                    throw;
                }
                handles.Add(handle);
                immediateParent = false;
                current = Path.GetDirectoryName(Path.TrimEndingDirectorySeparator(current))
                    ?? root;
            }

            var fileHandle = TryOpen(fullPath, out var openError);
            if (fileHandle is null)
            {
                if (!requireExistingFile && openError == ErrorFileNotFound)
                    return new VaultPathLease(fullPath, handles, fileExists: false,
                        fileIdentity: null);
                throw InvalidPath(requireExistingFile && openError == ErrorFileNotFound
                    ? "The enrolled vault file is missing."
                    : DescribeOpenFailure(fullPath, openError));
            }

            try { ValidateHandle(fileHandle, fullPath, expectDirectory: false); }
            catch
            {
                fileHandle.Dispose();
                throw;
            }
            handles.Add(fileHandle);
            return new VaultPathLease(fullPath, handles, fileExists: true,
                CaptureIdentity(fileHandle, fullPath));
        }
        catch
        {
            foreach (var handle in handles) handle.Dispose();
            throw;
        }
    }

    public void Dispose()
    {
        for (var i = _handles.Count - 1; i >= 0; i--) _handles[i].Dispose();
        _handles.Clear();
    }

    /// <summary>Confirms the enrolled name still resolves to the pinned file object.</summary>
    public void VerifyFileIdentity()
    {
        if (_fileIdentity is null) return;
        var handle = TryOpen(FullPath, out var error);
        if (handle is null) throw InvalidPath(DescribeOpenFailure(FullPath, error));
        using (handle)
        {
            ValidateHandle(handle, FullPath, expectDirectory: false);
            if (CaptureIdentity(handle, FullPath) != _fileIdentity.Value)
                throw InvalidPath("The enrolled VHDX was replaced during a privileged operation.");
        }
    }

    private static SafeFileHandle? TryOpen(string path, out int error)
    {
        var handle = CreateFile(path, GenericRead, FileShare.Read | FileShare.Write, IntPtr.Zero,
            FileMode.Open, FileFlagBackupSemantics | FileFlagOpenReparsePoint, IntPtr.Zero);
        if (!handle.IsInvalid)
        {
            error = 0;
            return handle;
        }

        error = Marshal.GetLastPInvokeError();
        handle.Dispose();
        return null;
    }

    private static void ValidateHandle(SafeFileHandle handle, string path, bool expectDirectory)
    {
        FileAttributeTagInfo info;
        if (!GetFileInformationByHandleEx(handle, FileInfoByHandleClass.FileAttributeTagInfo,
                out info, (uint)Marshal.SizeOf<FileAttributeTagInfo>()))
            throw InvalidPath(DescribeOpenFailure(path, Marshal.GetLastPInvokeError()));

        var attributes = (FileAttributes)info.FileAttributes;
        if ((attributes & FileAttributes.ReparsePoint) != 0)
            throw InvalidPath("The vault path changed into a symbolic link, junction, or mount point.");
        var isDirectory = (attributes & FileAttributes.Directory) != 0;
        if (isDirectory != expectDirectory)
            throw InvalidPath(expectDirectory
                ? "A vault folder changed into a file during validation."
                : "The vault container path points to a folder, not a VHDX file.");
    }

    private static FileIdentity CaptureIdentity(SafeFileHandle handle, string path)
    {
        FileIdInfo info;
        if (!GetFileInformationByHandleEx(handle, FileInfoByHandleClass.FileIdInfo,
                out info, (uint)Marshal.SizeOf<FileIdInfo>()))
            throw InvalidPath(DescribeOpenFailure(path, Marshal.GetLastPInvokeError()));
        return new FileIdentity(info.VolumeSerialNumber, info.FileId.LowPart, info.FileId.HighPart);
    }

    private static string DescribeOpenFailure(string path, int error) =>
        $"Windows could not safely pin '{path}': {new Win32Exception(error).Message}";

    private static VaultOperationException InvalidPath(string detail) =>
        new("VaultDrop stopped because the vault path changed or is unavailable.", detail);

    private enum FileInfoByHandleClass
    {
        FileAttributeTagInfo = 9,
        FileIdInfo = 18,
    }

    [StructLayout(LayoutKind.Sequential)]
    private struct FileAttributeTagInfo
    {
        public uint FileAttributes;
        public uint ReparseTag;
    }

    private readonly record struct FileIdentity(
        ulong VolumeSerialNumber, ulong LowPart, ulong HighPart);

    [StructLayout(LayoutKind.Sequential)]
    private struct FileId128
    {
        public ulong LowPart;
        public ulong HighPart;
    }

    [StructLayout(LayoutKind.Sequential)]
    private struct FileIdInfo
    {
        public ulong VolumeSerialNumber;
        public FileId128 FileId;
    }

    [DllImport("kernel32.dll", EntryPoint = "CreateFileW", CharSet = CharSet.Unicode,
        SetLastError = true)]
    private static extern SafeFileHandle CreateFile(string fileName, uint desiredAccess,
        FileShare shareMode, IntPtr securityAttributes, FileMode creationDisposition,
        uint flagsAndAttributes, IntPtr templateFile);

    [DllImport("kernel32.dll", SetLastError = true)]
    [return: MarshalAs(UnmanagedType.Bool)]
    private static extern bool GetFileInformationByHandleEx(SafeFileHandle fileHandle,
        FileInfoByHandleClass fileInformationClass, out FileAttributeTagInfo fileInformation,
        uint bufferSize);

    [DllImport("kernel32.dll", EntryPoint = "GetFileInformationByHandleEx", SetLastError = true)]
    [return: MarshalAs(UnmanagedType.Bool)]
    private static extern bool GetFileInformationByHandleEx(SafeFileHandle fileHandle,
        FileInfoByHandleClass fileInformationClass, out FileIdInfo fileInformation,
        uint bufferSize);
}
