using System.Diagnostics;
using System.IO;
using System.Runtime.InteropServices;

namespace VaultDrop.Security;

/// <summary>
/// Detects an elevated launch and offers the way back down. VaultDrop's
/// manifest is asInvoker, so the only way it runs elevated is an elevated
/// parent: right-click "Run as administrator", an elevated terminal, or a
/// compatibility shim. Elevated, two core features silently degrade — UIPI
/// blocks Explorer drag-and-drop into the window, and Windows Hello's
/// enrolment UI will not attach — so this is worth interrupting startup for.
/// </summary>
public static class ElevationGuard
{
    /// <summary>Marker argument carried by the de-elevated relaunch so the
    /// guard can never loop (on EnableLUA=0 machines de-elevation is
    /// impossible and every token reports elevated).</summary>
    public const string DeElevatedMarker = "--deelevated";

    /// <summary>Injectable for harnesses: the test gate may itself run
    /// elevated, and window behaviour must not depend on that.</summary>
    public static Func<bool> Probe { get; set; } = IsProcessElevated;

    public static bool ShouldOfferRestart(string[] args)
        => Probe() && !args.Contains(DeElevatedMarker, StringComparer.OrdinalIgnoreCase);

    public static bool IsProcessElevated()
    {
        if (!OpenProcessToken(GetCurrentProcess(), TokenQuery, out var token)) return false;
        try
        {
            return GetTokenInformation(token, TokenElevationClass, out var elevation,
                sizeof(int), out _) && elevation != 0;
        }
        finally { CloseHandle(token); }
    }

    /// <summary>
    /// Starts a non-elevated copy of this executable. Ladder: runas.exe with
    /// /trustlevel (forwards arguments, strips the admin token), then a plain
    /// shell launch via explorer.exe (loses arguments but still de-elevates).
    /// A Shell.Application COM object is deliberately NOT used: created
    /// in-process it inherits this elevated token and launches elevated.
    /// </summary>
    public static bool TryRestartDeElevated()
    {
        var exe = Environment.ProcessPath;
        if (exe is null || !File.Exists(exe)) return false;

        try
        {
            var arguments = "/trustlevel:0x20000 \"\\\"" + exe + "\\\" " + DeElevatedMarker + "\"";
            var runas = Process.Start(new ProcessStartInfo("runas.exe", arguments)
            {
                UseShellExecute = false,
                CreateNoWindow = true,
            });
            if (runas is not null) return true;
        }
        catch (Exception ex) when (ex is System.ComponentModel.Win32Exception or InvalidOperationException)
        {
        }

        try
        {
            Process.Start(new ProcessStartInfo("explorer.exe", "\"" + exe + "\"")
            {
                UseShellExecute = true,
            });
            return true;
        }
        catch (Exception ex) when (ex is System.ComponentModel.Win32Exception or InvalidOperationException)
        {
            return false;
        }
    }

    private const uint TokenQuery = 0x0008;
    private const int TokenElevationClass = 20;

    [DllImport("kernel32.dll")]
    private static extern IntPtr GetCurrentProcess();

    [DllImport("advapi32.dll", SetLastError = true)]
    private static extern bool OpenProcessToken(IntPtr process, uint access, out IntPtr token);

    [DllImport("advapi32.dll", SetLastError = true)]
    private static extern bool GetTokenInformation(IntPtr token, int infoClass,
        out int information, int length, out int returnLength);

    [DllImport("kernel32.dll", SetLastError = true)]
    private static extern bool CloseHandle(IntPtr handle);
}
