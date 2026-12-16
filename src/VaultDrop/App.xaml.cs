using System.IO;
using System.Windows;
using VaultDrop.Core.Config;
using VaultDrop.Core.Engine;
using VaultDrop.Core.Broker;
using VaultDrop.Security;
using System.Runtime.Versioning;
using System.Runtime.InteropServices;
using System.Windows.Interop;
using VaultDrop.Windows;

namespace VaultDrop;

[SupportedOSPlatform("windows10.0.10240")]
public partial class App : System.Windows.Application
{
    private Mutex? _instanceMutex;

    // Keep the system caption, Snap and window menu. Opt in to the Windows 11
    // dark frame when Windows is using dark mode. Older systems keep their default.
    [DllImport("dwmapi.dll")]
    [DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
    private static extern int DwmSetWindowAttribute(IntPtr hwnd, int attribute, ref int value, int size);

    private static void OnWindowLoaded(object sender, RoutedEventArgs e)
    {
        if (!ReferenceEquals(sender, e.OriginalSource)) return;
        var window = (Window)sender;
        var work = SystemParameters.WorkArea;
        if (window.ActualHeight > work.Height && window.SizeToContent == SizeToContent.Manual)
        {
            window.Height = Math.Max(window.MinHeight, work.Height);
            window.Top = work.Top;
        }
        if (SystemParameters.HighContrast) return;
        const int UseImmersiveDarkMode = 20;
        var handle = new WindowInteropHelper((Window)sender).Handle;
        var enabled = 1;
        _ = DwmSetWindowAttribute(handle, UseImmersiveDarkMode, ref enabled, sizeof(int));
    }

    protected override void OnStartup(StartupEventArgs e)
    {
        base.OnStartup(e);
        if (OperatingSystem.IsWindowsVersionAtLeast(10, 0, 22000))
            EventManager.RegisterClassHandler(typeof(Window), FrameworkElement.LoadedEvent,
                new RoutedEventHandler(OnWindowLoaded));

        // Elevated launches silently break Explorer drag-and-drop (UIPI) and
        // Windows Hello enrolment, so intercept before anything else starts.
        // The marker argument stops a loop on machines where de-elevation is
        // impossible (UAC disabled): the relaunched copy warns once and runs.
        if (ElevationGuard.ShouldOfferRestart(e.Args))
        {
            var answer = MessageBox.Show(
                "VaultDrop is running as administrator, which it does not need and " +
                "which breaks drag-and-drop from Explorer and Windows Hello.\n\n" +
                "Restart it normally?",
                "VaultDrop", MessageBoxButton.YesNo, MessageBoxImage.Warning,
                MessageBoxResult.Yes);
            if (answer == MessageBoxResult.Yes && ElevationGuard.TryRestartDeElevated())
            {
                Shutdown();
                return;
            }
        }

        // The de-elevated replacement can race the exiting elevated parent for
        // the single-instance mutex, so a marked launch retries briefly.
        var isFirstInstance = false;
        var deadline = e.Args.Contains(ElevationGuard.DeElevatedMarker, StringComparer.OrdinalIgnoreCase)
            ? DateTime.UtcNow.AddSeconds(5)
            : DateTime.UtcNow;
        while (true)
        {
            _instanceMutex?.Dispose();
            _instanceMutex = new Mutex(initiallyOwned: true, @"Local\VaultDrop.App.v1", out isFirstInstance);
            if (isFirstInstance || DateTime.UtcNow >= deadline) break;
            Thread.Sleep(250);
        }
        if (!isFirstInstance)
        {
            MessageBox.Show("VaultDrop is already running. Check the notification area.",
                "VaultDrop", MessageBoxButton.OK, MessageBoxImage.Information);
            Shutdown();
            return;
        }
        DispatcherUnhandledException += (_, args) =>
        {
            LogError(args.Exception);
            MessageBox.Show($"VaultDrop hit an unexpected error. Check that your vault is locked.\n\nThe error type was written to %LOCALAPPDATA%\\VaultDrop\\error.log",
                "VaultDrop", MessageBoxButton.OK, MessageBoxImage.Error);
            args.Handled = true;
        };
        AppDomain.CurrentDomain.UnhandledException += (_, args) => LogError(args.ExceptionObject as Exception);

        var store = new ConfigStore();
        var config = store.Load();
        var broker = new BrokerClient();
        var hello = new WindowsHelloCredential();
        WizardWindow.HelloAvailabilityProbe = async () =>
            OperatingSystem.IsWindowsVersionAtLeast(10, 0, 26100)
            && await global::Windows.Security.Credentials.KeyCredentialManager.IsSupportedAsync();

        var needsSetup = config.VhdPath is null;
        // Never send a configured user through creation after a failed start.
        // Check the authenticated service even if the local config was lost.
        var installed = Microsoft.Win32.Registry.LocalMachine.OpenSubKey(
            $@"SYSTEM\CurrentControlSet\Services\{BrokerEndpoint.ServiceName}");
        using (installed)
        {
            if (installed is not null || !needsSetup)
            {
                if (!TryReachBroker(broker, out var build))
                {
                    var retry = installed is not null && MessageBox.Show(
                        "The unlock service did not answer. Start it now? Windows will ask for administrator approval.",
                        "VaultDrop", MessageBoxButton.YesNo, MessageBoxImage.Warning, MessageBoxResult.Yes)
                        == MessageBoxResult.Yes;
                    if (!retry || !BrokerServiceControl.TryStart() || !TryReachBroker(broker, out build))
                    {
                        MessageBox.Show("The unlock service is unavailable. Close VaultDrop and run the current installer to repair it. Your vault and enrolment are kept.",
                            "VaultDrop", MessageBoxButton.OK, MessageBoxImage.Warning);
                        Shutdown();
                        return;
                    }
                }
                if (!ProductBuild.Matches(build))
                {
                    MessageBox.Show("The app and unlock service are different versions. Run the latest VaultDrop installer to update both, then open VaultDrop from Start.",
                        "VaultDrop update needed", MessageBoxButton.OK, MessageBoxImage.Warning);
                    Shutdown();
                    return;
                }
            }
        }

        if (needsSetup)
        {
            var wizard = new WizardWindow(store, config, broker, hello, new BrokerInstaller());
            if (wizard.ShowDialog() != true) { Shutdown(); return; }
            config = store.Load();
        }
        var main = new MainWindow(store, config, broker, hello);
        // Windows logoff/shutdown kills the process without running our exit path,
        // and an unlocked vault is an OS-level state that would outlive us.
        SessionEnding += (_, _) =>
        {
            try { Task.Run(() => broker.LockAsync()).GetAwaiter().GetResult(); }
            catch (BrokerClientException) { }
        };
        Microsoft.Win32.SessionSwitchEventHandler sessionSwitch = (_, args) =>
        {
            if (args.Reason == Microsoft.Win32.SessionSwitchReason.SessionLock)
            {
                main.SetWindowsSessionLocked(true);
                try { Task.Run(() => broker.LockAsync()).GetAwaiter().GetResult(); }
                catch (BrokerClientException) { }
            }
            else if (args.Reason == Microsoft.Win32.SessionSwitchReason.SessionUnlock)
            {
                main.SetWindowsSessionLocked(false);
                _ = main.Dispatcher.InvokeAsync(main.RefreshStatusAsync).Task.Unwrap();
            }
        };
        Microsoft.Win32.SystemEvents.SessionSwitch += sessionSwitch;
        Exit += (_, _) => Microsoft.Win32.SystemEvents.SessionSwitch -= sessionSwitch;
        main.Show();
    }

    /// <summary>
    /// Task.Run pushes the pipe call onto the thread pool, so its async
    /// continuations never need the UI thread this blocks. Awaiting PingAsync
    /// directly here deadlocks whenever the pipe answer arrives asynchronously,
    /// leaving the app running with no window at all.
    /// </summary>
    private static bool TryReachBroker(BrokerClient broker, out string? build)
    {
        try
        {
            build = Task.Run(() => broker.ReadBuildAsync()).GetAwaiter().GetResult();
            return true;
        }
        catch (BrokerClientException) { build = null; return false; }
    }

    protected override void OnExit(ExitEventArgs e)
    {
        _instanceMutex?.Dispose();
        base.OnExit(e);
    }

    private static void LogError(Exception? ex)
    {
        try
        {
            var dir = Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.LocalApplicationData), "VaultDrop");
            Directory.CreateDirectory(dir);
            File.AppendAllText(Path.Combine(dir, "error.log"), $"[{DateTime.Now:yyyy-MM-dd HH:mm:ss}] {ex?.GetType().Name}\r\n");
        }
        catch { /* logging must never take the app down */ }
    }
}
