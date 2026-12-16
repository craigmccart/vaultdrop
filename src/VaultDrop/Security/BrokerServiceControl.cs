using System.Diagnostics;

namespace VaultDrop.Security;

/// <summary>
/// Starts an already-installed broker service. A configured vault means setup
/// ran once, so an unreachable broker is far more likely to be a stopped
/// service than a missing installation - and answering that with a fresh setup
/// run walks the user back through vault creation for no reason.
/// </summary>
public static class BrokerServiceControl
{
    /// <summary>Overridable for tests: runs the elevated start and reports
    /// whether Windows accepted the request.</summary>
    public static Func<string, bool> ElevatedStart { get; set; } = StartViaServiceController;

    /// <summary>
    /// Asks Windows to start the service. Returns false if the user declines
    /// the elevation prompt, the service does not exist, or the start fails -
    /// every one of which must fall back to the caller's normal path rather
    /// than pretending the broker is available.
    /// </summary>
    public static bool TryStart(string serviceName = Core.Broker.BrokerEndpoint.ServiceName)
    {
        try { return ElevatedStart(serviceName); }
        catch (Exception ex) when (ex is System.ComponentModel.Win32Exception
            or InvalidOperationException or PlatformNotSupportedException)
        {
            return false;
        }
    }

    private static bool StartViaServiceController(string serviceName)
    {
        // sc.exe rather than a ServiceController dependency: starting a service
        // needs elevation, so this has to cross a UAC boundary as its own
        // process regardless, and sc.exe is already how Setup manages it.
        var start = new ProcessStartInfo(System.IO.Path.Combine(Environment.SystemDirectory, "sc.exe"), $"start \"{serviceName}\"")
        {
            WorkingDirectory = Environment.SystemDirectory,
            UseShellExecute = true,
            Verb = "runas",
            WindowStyle = ProcessWindowStyle.Hidden,
        };
        using var process = Process.Start(start);
        if (process is null) return false;
        process.WaitForExit(30_000);
        // Exit code 0 is "start signalled"; 1056 is "already running", which is
        // just as good an outcome for the caller.
        return process.HasExited && (process.ExitCode == 0 || process.ExitCode == 1056);
    }
}
