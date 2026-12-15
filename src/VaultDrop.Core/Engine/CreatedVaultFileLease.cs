using System.ComponentModel;
using System.Runtime.InteropServices;
using Microsoft.Win32.SafeHandles;

namespace VaultDrop.Core.Engine;

/// <summary>
/// Pins the VHDX produced by DiskPart and records its NTFS/ReFS file identity.
/// Failure cleanup deletes only that captured object, never a later file that
/// appears at the same name.
/// </summary>
internal sealed class CreatedVaultFileLease : IDisposable
{
    private const uint GenericRead = 0x80000000;
    private const uint DeleteAccess = 0x00010000;
    private const uint FileReadAttributes = 0x00000080;
    private const uint OpenExisting = 3;
    private const uint FileFlagBackupSemantics = 0x02000000;
    private const uint FileFlagOpenReparsePoint = 0x00200000;
    private const int ErrorFileNotFound = 2;
    private SafeFileHandle? _pin;
    private readonly string _path;
    private readonly FileIdentity _identity;

    private CreatedVaultFileLease(string path, SafeFileHandle pin, FileIdentity identity)
    {
        _path = path;
        _pin = pin;
        _identity = identity;
    }

    public static CreatedVaultFileLease Capture(string path)
    {
        var handle = Open(path, GenericRead, FileShare.Read | FileShare.Write);
        try
        {
            RejectReparsePoint(handle, path);
            return new CreatedVaultFileLease(path, handle, ReadIdentity(handle, path));
        }
        catch
        {
            handle.Dispose();
            throw;
        }
    }

    public bool DeleteCapturedFile()
    {
        _pin?.Dispose();
        _pin = null;

        SafeFileHandle handle;
        try
        {
            handle = Open(_path, DeleteAccess | FileReadAttributes,
                FileShare.Read | FileShare.Write);
        }
        catch (IOException ex) when (ex.InnerException is Win32Exception
        { NativeErrorCode: ErrorFileNotFound })
        {
            return true;
        }

        using (handle)
        {
            RejectReparsePoint(handle, _path);
            if (ReadIdentity(handle, _path) != _identity)
                throw new IOException(
                    "VaultDrop refused to delete a file that replaced the partial vault.");
            var disposition = new FileDispositionInfo { DeleteFile = true };
            if (!SetFileInformationByHandle(handle, FileInfoByHandleClass.FileDispositionInfo,
                    ref disposition, (uint)Marshal.SizeOf<FileDispositionInfo>()))
                throw NewIOException(_path, Marshal.GetLastPInvokeError());
        }
        return true;
    }

    public void Dispose()
    {
        _pin?.Dispose();
        _pin = null;
    }

    private static SafeFileHandle Open(string path, uint access, FileShare share)
    {
        var handle = CreateFile(path, access, share, IntPtr.Zero, OpenExisting,
            FileFlagBackupSemantics | FileFlagOpenReparsePoint, IntPtr.Zero);
        if (!handle.IsInvalid) return handle;
        var error = Marshal.GetLastPInvokeError();
        handle.Dispose();
        throw NewIOException(path, error);
    }

    private static void RejectReparsePoint(SafeFileHandle handle, string path)
    {
        FileAttributeTagInfo info;
        if (!GetFileInformationByHandleEx(handle, FileInfoByHandleClass.FileAttributeTagInfo,
                out info, (uint)Marshal.SizeOf<FileAttributeTagInfo>()))
            throw NewIOException(path, Marshal.GetLastPInvokeError());
        var attributes = (FileAttributes)info.FileAttributes;
        if ((attributes & FileAttributes.ReparsePoint) != 0
            || (attributes & FileAttributes.Directory) != 0)
            throw new IOException("The created vault path is not a regular VHDX file.");
    }

    private static FileIdentity ReadIdentity(SafeFileHandle handle, string path)
    {
        FileIdInfo info;
        if (!GetFileInformationByHandleEx(handle, FileInfoByHandleClass.FileIdInfo,
                out info, (uint)Marshal.SizeOf<FileIdInfo>()))
            throw NewIOException(path, Marshal.GetLastPInvokeError());
        return new FileIdentity(info.VolumeSerialNumber, info.FileId.LowPart, info.FileId.HighPart);
    }

    private static IOException NewIOException(string path, int error) =>
        new($"Windows could not safely track '{Path.GetFileName(path)}'.",
            new Win32Exception(error));

    private readonly record struct FileIdentity(
        ulong VolumeSerialNumber, ulong LowPart, ulong HighPart);

    private enum FileInfoByHandleClass
    {
        FileDispositionInfo = 4,
        FileAttributeTagInfo = 9,
        FileIdInfo = 18,
    }

    [StructLayout(LayoutKind.Sequential)]
    private struct FileDispositionInfo
    {
        [MarshalAs(UnmanagedType.Bool)] public bool DeleteFile;
    }

    [StructLayout(LayoutKind.Sequential)]
    private struct FileAttributeTagInfo
    {
        public uint FileAttributes;
        public uint ReparseTag;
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
    private static extern SafeFileHandle CreateFile(string fileName, uint desiredAccess,
        FileShare shareMode, IntPtr securityAttributes, uint creationDisposition,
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

    [DllImport("kernel32.dll", SetLastError = true)]
    [return: MarshalAs(UnmanagedType.Bool)]
    private static extern bool SetFileInformationByHandle(SafeFileHandle fileHandle,
        FileInfoByHandleClass fileInformationClass, ref FileDispositionInfo fileInformation,
        uint bufferSize);
}
