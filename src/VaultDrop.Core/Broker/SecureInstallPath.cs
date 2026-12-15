using System.ComponentModel;
using System.Runtime.InteropServices;
using Microsoft.Win32.SafeHandles;

namespace VaultDrop.Core.Broker;

internal static class SecureInstallPath
{
    private const uint FileFlagBackupSemantics = 0x02000000;
    private const uint FileFlagOpenReparsePoint = 0x00200000;
    private const uint FileListDirectory = 0x00000001;

    public static IDisposable LockDirectory(string path)
    {
        var fullPath = Path.GetFullPath(path);
        EnsureNoReparsePoints(fullPath);
        // Denying FILE_SHARE_DELETE is what pins the directory name against
        // replacement. Request only directory-read access ourselves so an
        // independent resolver, including Windows' UAC service, does not have
        // to opt into delete sharing merely to traverse the verified path.
        var handle = CreateFile(fullPath, FileListDirectory,
            FileShare.Read | FileShare.Write, IntPtr.Zero, FileMode.Open,
            FileFlagBackupSemantics | FileFlagOpenReparsePoint, IntPtr.Zero);
        if (handle.IsInvalid)
        {
            var error = Marshal.GetLastWin32Error();
            handle.Dispose();
            throw new IOException("Could not lock the privileged directory against replacement.",
                new Win32Exception(error));
        }

        if (!GetFileInformationByHandleEx(handle, FileInfoByHandleClass.FileAttributeTagInfo,
                out var information, (uint)Marshal.SizeOf<FileAttributeTagInfo>()))
        {
            var error = Marshal.GetLastWin32Error();
            handle.Dispose();
            throw new IOException("Could not verify the privileged directory handle.",
                new Win32Exception(error));
        }

        if ((information.FileAttributes & FileAttributes.Directory) == 0
            || (information.FileAttributes & FileAttributes.ReparsePoint) != 0)
        {
            handle.Dispose();
            throw new UnauthorizedAccessException("The privileged directory is a filesystem link or not a directory.");
        }
        return handle;
    }

    public static void EnsureNoReparsePoints(string path)
    {
        ArgumentException.ThrowIfNullOrWhiteSpace(path);
        var fullPath = Path.GetFullPath(path);
        if (!Path.IsPathFullyQualified(fullPath))
            throw new ArgumentException("The privileged path must be fully qualified.", nameof(path));

        var root = Path.GetPathRoot(fullPath)
            ?? throw new ArgumentException("The privileged path has no filesystem root.", nameof(path));
        var current = root;
        CheckExistingComponent(current);

        var relative = fullPath[root.Length..];
        foreach (var component in relative.Split(Path.DirectorySeparatorChar,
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
            throw new UnauthorizedAccessException(
                $"The privileged path contains a filesystem link: {path}");
        return true;
    }

    private enum FileInfoByHandleClass
    {
        FileAttributeTagInfo = 9,
    }

    [StructLayout(LayoutKind.Sequential)]
    private struct FileAttributeTagInfo
    {
        public FileAttributes FileAttributes;
        public uint ReparseTag;
    }

    [DllImport("kernel32.dll", EntryPoint = "CreateFileW", CharSet = CharSet.Unicode,
        SetLastError = true)]
    private static extern SafeFileHandle CreateFile(
        string fileName,
        uint desiredAccess,
        FileShare shareMode,
        IntPtr securityAttributes,
        FileMode creationDisposition,
        uint flagsAndAttributes,
        IntPtr templateFile);

    [DllImport("kernel32.dll", SetLastError = true)]
    [return: MarshalAs(UnmanagedType.Bool)]
    private static extern bool GetFileInformationByHandleEx(
        SafeFileHandle file,
        FileInfoByHandleClass fileInformationClass,
        out FileAttributeTagInfo fileInformation,
        uint bufferSize);
}
