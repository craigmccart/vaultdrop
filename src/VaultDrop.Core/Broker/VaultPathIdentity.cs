using System.Runtime.InteropServices;
using System.Runtime.Versioning;
using System.Text;

namespace VaultDrop.Core.Broker;

public sealed record VaultVolumeIdentity(string VolumeGuidPath, string RelativePath);

/// <summary>
/// Captures and resolves the Windows volume identity behind a vault path. A
/// volume GUID survives normal drive-letter changes and avoids trusting a
/// different removable disk that later receives the old letter.
/// </summary>
public static class VaultPathIdentity
{
    private const int ErrorMoreData = 234;

    [SupportedOSPlatform("windows")]
    public static VaultVolumeIdentity? Capture(string path)
    {
        var fullPath = VaultPathPolicy.Validate(path);
        var probe = File.Exists(fullPath) || Directory.Exists(fullPath)
            ? fullPath
            : Path.GetDirectoryName(fullPath);
        while (!string.IsNullOrEmpty(probe) && !Directory.Exists(probe) && !File.Exists(probe))
            probe = Path.GetDirectoryName(probe);
        if (string.IsNullOrEmpty(probe)) return null;

        var mount = new StringBuilder(1024);
        if (!GetVolumePathName(probe, mount, (uint)mount.Capacity)) return null;
        var mountPath = mount.ToString();
        var volume = new StringBuilder(64);
        if (!GetVolumeNameForVolumeMountPoint(WithTrailingSlash(mountPath),
                volume, (uint)volume.Capacity)) return null;

        var relative = Path.GetRelativePath(mountPath, fullPath);
        return IsValid(volume.ToString(), relative)
            ? new VaultVolumeIdentity(volume.ToString(), relative)
            : null;
    }

    [SupportedOSPlatform("windows")]
    public static string? Resolve(string originalPath, string? volumeGuidPath, string? relativePath)
    {
        if (volumeGuidPath is null && relativePath is null)
        {
            try { return VaultPathPolicy.Validate(originalPath); }
            catch (ArgumentException) { return null; }
        }
        if (!IsValid(volumeGuidPath, relativePath)) return null;

        foreach (var mountPath in GetMountPaths(volumeGuidPath!))
        {
            if (!Directory.Exists(mountPath)) continue;
            var candidate = Path.GetFullPath(Path.Combine(mountPath, relativePath!));
            var check = Path.GetRelativePath(mountPath, candidate);
            if (IsSafeRelative(check))
            {
                try { return VaultPathPolicy.Validate(candidate); }
                catch (ArgumentException) { }
            }
        }
        return null;
    }

    public static bool IsValid(string? volumeGuidPath, string? relativePath)
    {
        if (string.IsNullOrWhiteSpace(volumeGuidPath) || string.IsNullOrWhiteSpace(relativePath))
            return false;
        const string prefix = @"\\?\Volume{";
        if (!volumeGuidPath.StartsWith(prefix, StringComparison.OrdinalIgnoreCase)
            || !volumeGuidPath.EndsWith(@"}\", StringComparison.Ordinal)
            || !Guid.TryParse(volumeGuidPath[prefix.Length..^2], out _))
            return false;
        return IsSafeRelative(relativePath);
    }

    private static bool IsSafeRelative(string relativePath)
    {
        return VaultPathPolicy.IsSafeRelativePath(relativePath);
    }

    private static IReadOnlyList<string> GetMountPaths(string volumeGuidPath)
    {
        var buffer = new char[1024];
        if (!GetVolumePathNamesForVolumeName(volumeGuidPath, buffer, (uint)buffer.Length, out var required))
        {
            if (Marshal.GetLastWin32Error() != ErrorMoreData || required == 0) return [];
            buffer = new char[required];
            if (!GetVolumePathNamesForVolumeName(volumeGuidPath, buffer, (uint)buffer.Length, out _))
                return [];
        }
        return new string(buffer).Split('\0', StringSplitOptions.RemoveEmptyEntries);
    }

    private static string WithTrailingSlash(string path) =>
        path.EndsWith(Path.DirectorySeparatorChar) ? path : path + Path.DirectorySeparatorChar;

    [DllImport("kernel32.dll", CharSet = CharSet.Unicode, SetLastError = true)]
    [return: MarshalAs(UnmanagedType.Bool)]
    private static extern bool GetVolumePathName(string fileName, StringBuilder volumePathName,
        uint bufferLength);

    [DllImport("kernel32.dll", CharSet = CharSet.Unicode, SetLastError = true)]
    [return: MarshalAs(UnmanagedType.Bool)]
    private static extern bool GetVolumeNameForVolumeMountPoint(string volumeMountPoint,
        StringBuilder volumeName, uint bufferLength);

    [DllImport("kernel32.dll", CharSet = CharSet.Unicode, SetLastError = true)]
    [return: MarshalAs(UnmanagedType.Bool)]
    private static extern bool GetVolumePathNamesForVolumeName(string volumeName, char[] volumePathNames,
        uint bufferLength, out uint returnLength);
}
