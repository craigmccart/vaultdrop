using System.Runtime.InteropServices;
using System.Text;

namespace VaultDrop.Core.Broker;

/// <summary>Validates a vault container path before any privileged disk operation.</summary>
public static class VaultPathPolicy
{
    private static readonly HashSet<string> ReservedNames = new(StringComparer.OrdinalIgnoreCase)
    {
        "CON", "PRN", "AUX", "NUL",
        "COM1", "COM2", "COM3", "COM4", "COM5", "COM6", "COM7", "COM8", "COM9",
        "LPT1", "LPT2", "LPT3", "LPT4", "LPT5", "LPT6", "LPT7", "LPT8", "LPT9",
    };

    public static string Validate(string path)
    {
        if (string.IsNullOrWhiteSpace(path)
            || path.Any(char.IsControl)
            || path.Contains('"')
            || path.StartsWith(@"\\?\", StringComparison.Ordinal)
            || path.StartsWith(@"\\.\", StringComparison.Ordinal)
            || path.StartsWith(@"\\", StringComparison.Ordinal))
            throw Invalid();

        string fullPath;
        try { fullPath = Path.GetFullPath(path); }
        catch (Exception ex) when (ex is ArgumentException or IOException or NotSupportedException)
        {
            throw new ArgumentException("The vault path is invalid.", nameof(path), ex);
        }

        if (!Path.IsPathFullyQualified(fullPath)
            || !string.Equals(Path.GetExtension(fullPath), ".vhdx", StringComparison.OrdinalIgnoreCase))
            throw Invalid();

        var root = Path.GetPathRoot(fullPath);
        if (string.IsNullOrEmpty(root) || root.StartsWith(@"\\", StringComparison.Ordinal))
            throw Invalid();
        if (!IsSupportedLocalDrive(new DriveInfo(root).DriveType, QueryDriveTarget(root)))
            throw new ArgumentException(
                "The vault must be stored on a directly attached local drive, not a network or substituted drive.",
                nameof(path));
        var relative = fullPath[root.Length..];
        if (!IsSafeRelativePath(relative)) throw Invalid();

        var current = File.Exists(fullPath) || Directory.Exists(fullPath)
            ? fullPath
            : Path.GetDirectoryName(fullPath);
        while (!string.IsNullOrEmpty(current) && !File.Exists(current) && !Directory.Exists(current))
            current = Path.GetDirectoryName(current);
        while (!string.IsNullOrEmpty(current))
        {
            if ((File.GetAttributes(current) & FileAttributes.ReparsePoint) != 0)
                throw new ArgumentException(
                    "The vault path cannot pass through a symbolic link, junction, or mount point.", nameof(path));
            var parent = Path.GetDirectoryName(Path.TrimEndingDirectorySeparator(current));
            if (string.IsNullOrEmpty(parent) || parent.Equals(current, StringComparison.OrdinalIgnoreCase)) break;
            current = parent;
        }
        return fullPath;
    }

    internal static bool IsSafeRelativePath(string relativePath)
    {
        if (string.IsNullOrWhiteSpace(relativePath)
            || Path.IsPathFullyQualified(relativePath)
            || relativePath.Any(char.IsControl)
            || relativePath.Contains(':')
            || relativePath.Contains('"')) return false;

        var parts = relativePath.Split(['\\', '/'], StringSplitOptions.RemoveEmptyEntries);
        if (parts.Length == 0) return false;
        foreach (var part in parts)
        {
            if (part is "." or ".." || part.EndsWith(' ') || part.EndsWith('.')) return false;
            if (part.IndexOfAny(['<', '>', '|', '?', '*']) >= 0) return false;
            var deviceName = part.Split('.', 2)[0];
            if (ReservedNames.Contains(deviceName)) return false;
        }
        return true;
    }

    internal static bool IsSupportedLocalDrive(DriveType driveType, string deviceTarget)
    {
        if (driveType is not (DriveType.Fixed or DriveType.Removable)) return false;
        if (string.IsNullOrWhiteSpace(deviceTarget)) return false;
        return !deviceTarget.StartsWith(@"\??\", StringComparison.OrdinalIgnoreCase)
               && !deviceTarget.StartsWith(@"\Device\Mup", StringComparison.OrdinalIgnoreCase)
               && !deviceTarget.StartsWith(@"\Device\LanmanRedirector", StringComparison.OrdinalIgnoreCase);
    }

    private static string QueryDriveTarget(string root)
    {
        var device = root.TrimEnd(Path.DirectorySeparatorChar);
        if (device.Length != 2 || device[1] != ':') return string.Empty;
        var buffer = new StringBuilder(1024);
        return QueryDosDevice(device, buffer, buffer.Capacity) == 0
            ? string.Empty
            : buffer.ToString();
    }

    private static ArgumentException Invalid() =>
        new("Use an absolute local .vhdx path without device namespaces, links, control characters, or reserved names.",
            "path");

    [DllImport("kernel32.dll", EntryPoint = "QueryDosDeviceW", CharSet = CharSet.Unicode,
        SetLastError = true)]
    private static extern uint QueryDosDevice(string deviceName, StringBuilder targetPath,
        int maximumLength);
}
