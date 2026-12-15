using System.ComponentModel;
using System.Runtime.InteropServices;
using Microsoft.Win32.SafeHandles;

namespace VaultDrop.Core.Files;

/// <summary>
/// Stable identity for one open file on one mounted volume. Unlike a path,
/// this is the same for hard links and short-name aliases.
/// </summary>
internal readonly record struct FileSystemIdentity(
    ulong VolumeSerialNumber, ulong FileIdLow, ulong FileIdHigh)
{
    private const uint OpenExisting = 3;
    private const uint FileFlagBackupSemantics = 0x02000000;

    public static FileSystemIdentity FromPath(string path)
    {
        using var handle = CreateFile(path, 0,
            FileShare.ReadWrite | FileShare.Delete, IntPtr.Zero, OpenExisting,
            FileFlagBackupSemantics, IntPtr.Zero);
        if (handle.IsInvalid)
            throw NewIOException(path, Marshal.GetLastWin32Error());
        return FromHandle(handle, path);
    }

    public static bool TryFromPath(string path, out FileSystemIdentity identity)
    {
        try
        {
            identity = FromPath(path);
            return true;
        }
        catch (IOException)
        {
            identity = default;
            return false;
        }
    }

    public static FileSystemIdentity FromHandle(SafeFileHandle handle, string path)
    {
        if (!GetFileInformationByHandleEx(handle, FileInfoByHandleClass.FileIdInfo,
                out var info, (uint)Marshal.SizeOf<FileIdInfo>()))
            throw NewIOException(path, Marshal.GetLastWin32Error());
        return new FileSystemIdentity(info.VolumeSerialNumber,
            info.FileId.LowPart, info.FileId.HighPart);
    }

    private static IOException NewIOException(string path, int error) =>
        new($"Could not verify file identity for '{Path.GetFileName(path)}'.",
            new Win32Exception(error));

    private enum FileInfoByHandleClass
    {
        FileIdInfo = 18,
    }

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
    private static extern SafeFileHandle CreateFile(
        string fileName,
        uint desiredAccess,
        FileShare shareMode,
        IntPtr securityAttributes,
        uint creationDisposition,
        uint flagsAndAttributes,
        IntPtr templateFile);

    [DllImport("kernel32.dll", SetLastError = true)]
    [return: MarshalAs(UnmanagedType.Bool)]
    private static extern bool GetFileInformationByHandleEx(
        SafeFileHandle file,
        FileInfoByHandleClass fileInformationClass,
        out FileIdInfo fileInformation,
        uint bufferSize);
}
