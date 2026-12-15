// Design-review harness: renders each VaultDrop window to PNG using a fake
// process runner, so the visuals can be checked without admin rights, without
// a real vault, and without stealing focus from whatever else is on screen.
using System.IO;
using System.Windows;
using System.Windows.Media;
using System.Windows.Media.Imaging;
using VaultDrop.Core.Broker;
using VaultDrop.Core.Config;
using VaultDrop.Core.Engine;
using VaultDrop.Security;
using VaultDrop.Windows;

namespace VaultDrop.Preview;

public static class PreviewApp
{
    private sealed class ScriptedRunner : IProcessRunner
    {
        private readonly Func<string> _next;
        public ScriptedRunner(Func<string> next) => _next = next;
        public Task<ProcessResult> RunAsync(string fileName, string arguments, string? stdin = null, CancellationToken ct = default)
            => Task.FromResult(new ProcessResult(0, _next(), ""));
    }

    private sealed class PreviewHello : IWindowsHelloCredential
    {
        public Task<byte[]> GetOrEnrolAsync(Window owner) => throw new NotSupportedException();
        public IReadOnlyList<WindowsHelloCredentialSlot> GetUnlockCandidates() =>
            throw new NotSupportedException();
        public Task<byte[]?> SignAsync(Window owner, byte[] payload,
            WindowsHelloCredentialSlot? slot = null) => throw new NotSupportedException();
        public Task<PreparedWindowsHelloCredential> PrepareReplacementAsync(Window owner) =>
            throw new NotSupportedException();
        public Task CommitReplacementAsync(PreparedWindowsHelloCredential replacement) =>
            throw new NotSupportedException();
        public Task CancelReplacementAsync(PreparedWindowsHelloCredential replacement) =>
            throw new NotSupportedException();
        public Task ConfirmActiveAsync(WindowsHelloCredentialSlot slot) =>
            throw new NotSupportedException();
    }

    private sealed class PreviewInstaller : IBrokerInstaller
    {
        public Task InstallAsync(Window owner, string vhdPath, byte[] helloPublicKey,
            CancellationToken cancellationToken = default) => throw new NotSupportedException();
    }

    private sealed class PreviewBroker : IVaultBrokerClient
    {
        public VaultStatus Status { get; set; } = new(
            VaultState.Locked,
            null,
            null,
            MachineSecretProtection: MachineSecretProtectionProvider.Tpm,
            WindowsVolumeEncryption: WindowsVolumeEncryptionState.Protected);

        private static Task<T> Unused<T>() => throw new NotSupportedException();
        public Task PingAsync(CancellationToken cancellationToken = default) => throw new NotSupportedException();
        public Task<VaultStatus> GetStatusAsync(CancellationToken cancellationToken = default) =>
            Task.FromResult(Status);
        public Task<BrokerChallenge> BeginCreateAsync(CancellationToken cancellationToken = default) => Unused<BrokerChallenge>();
        public Task<CreateVaultResult> CompleteCreateAsync(string challengeId, byte[] signature, int sizeMb,
            CancellationToken cancellationToken = default) => Unused<CreateVaultResult>();
        public Task<BrokerChallenge> BeginRecoveryAcknowledgementAsync(
            CancellationToken cancellationToken = default) => Unused<BrokerChallenge>();
        public Task AcknowledgeRecoveryAsync(string challengeId, byte[] signature,
            string recoveryDeliveryId, CancellationToken cancellationToken = default) =>
            throw new NotSupportedException();
        public Task<BrokerChallenge> BeginEnrolExistingAsync(CancellationToken cancellationToken = default) => Unused<BrokerChallenge>();
        public Task<VaultStatus> CompleteEnrolExistingAsync(string challengeId, byte[] signature,
            string recoveryPassword, CancellationToken cancellationToken = default) => Unused<VaultStatus>();
        public Task<BrokerChallenge> BeginUnlockAsync(CancellationToken cancellationToken = default) => Unused<BrokerChallenge>();
        public Task<VaultStatus> CompleteUnlockAsync(string challengeId, byte[] signature,
            CancellationToken cancellationToken = default) => Unused<VaultStatus>();
        public Task<VaultStatus> UnlockWithRecoveryAsync(string recoveryPassword,
            CancellationToken cancellationToken = default) => Unused<VaultStatus>();
        public Task<BrokerChallenge> BeginReenrolAsync(CancellationToken cancellationToken = default) => Unused<BrokerChallenge>();
        public Task<VaultStatus> CompleteRecoveryReenrolAsync(string challengeId, byte[] signature,
            byte[] newHelloPublicKey, string recoveryPassword, CancellationToken cancellationToken = default) => Unused<VaultStatus>();
        public Task<BrokerChallenge> BeginPendingRecoveryRepairAsync(
            CancellationToken cancellationToken = default) => Unused<BrokerChallenge>();
        public Task<VaultStatus> CompletePendingRecoveryRepairAsync(string challengeId,
            byte[] signature, byte[] newHelloPublicKey, string recoveryPassword,
            string recoveryDeliveryId, CancellationToken cancellationToken = default) =>
            Unused<VaultStatus>();
        public Task<VaultStatus> LockAsync(CancellationToken cancellationToken = default)
        {
            Status = Status with { State = VaultState.Locked, Drive = null, FreeBytes = null };
            return Task.FromResult(Status);
        }
        public Task HeartbeatAsync(CancellationToken cancellationToken = default) => Task.CompletedTask;
    }

    private static string _outDir = "";

    [STAThread]
    public static void Main(string[] args)
    {
        // The gate may run elevated; window behaviour must not vary with it.
        VaultDrop.Security.ElevationGuard.Probe = () => false;
        WizardWindow.HelloAvailabilityProbe = () => Task.FromResult(true);
        _outDir = args.Length > 0 ? args[0] : @"C:\tmp\VaultDropShots";
        Directory.CreateDirectory(_outDir);

        var app = new Application
        {
            Resources = new ResourceDictionary
            {
                MergedDictionaries =
                {
                    new ResourceDictionary { Source = new Uri("pack://application:,,,/VaultDrop;component/Theme/Tokens.xaml") },
                },
            },
            ShutdownMode = ShutdownMode.OnExplicitShutdown,
        };

        app.Startup += async (_, _) =>
        {
            try { await CaptureAllAsync(args.Contains("--extra")); }
            catch (Exception ex)
            {
                File.WriteAllText(Path.Combine(_outDir, "preview-error.txt"), ex.ToString());
                Environment.ExitCode = 1;
            }
            finally { app.Shutdown(); }
        };
        app.Run();
    }

    private static async Task CaptureAllAsync(bool extra)
    {
        var log = new List<string>();
        var configDir = Path.Combine(_outDir, "demo-data");
        Directory.CreateDirectory(configDir);
        var fakeVhd = Path.Combine(configDir, "Personal.vhdx");
        File.WriteAllText(fakeVhd, "not a real vault, just needs to exist for status checks");
        // Use a private demo directory, never a drive letter that might refer
        // to a user's real disk. The normal contents service reads these fixtures.
        var demoContents = Path.Combine(configDir, "contents");
        Directory.CreateDirectory(Path.Combine(demoContents, "Recovery codes"));
        Directory.CreateDirectory(Path.Combine(demoContents, "Personal documents"));
        using (var example = File.Create(Path.Combine(demoContents, "Emergency contacts.pdf")))
            example.SetLength(124 * 1024);
        foreach (var entry in new DirectoryInfo(demoContents).EnumerateFileSystemInfos())
            entry.LastWriteTime = new DateTime(2026, 9, 28, 10, 0, 0);

        var store = new ConfigStore(configDir);
        var config = new VaultConfig { VhdPath = fakeVhd, AutoLockMinutes = 5 };
        store.Save(config);

        // Main window: normal locked/open states, followed by the important
        // software-key/unencrypted/open risk state at the minimum window size.
        var previewBroker = new PreviewBroker();
        var main = new MainWindow(store, config, previewBroker, new PreviewHello())
        { WindowStartupLocation = WindowStartupLocation.Manual, Left = -3000, Top = -3000 };
        main.Show();
        await SettleAsync();
        Save(main, "main-locked.png");
        log.Add("main-locked.png");

        previewBroker.Status = new VaultStatus(
            VaultState.Unlocked,
            demoContents,
            471859200,
            fakeVhd,
            MachineSecretProtectionProvider.Tpm,
            WindowsVolumeEncryptionState.Protected);
        await main.RefreshStatusAsync();
        await SettleAsync(700); // let the bolt animation finish
        if (FindByName<System.Windows.Controls.ListView>(main, "ContentsList")!.Items.Count != 3)
            throw new InvalidOperationException("Preview demo contents did not load.");
        FindByName<System.Windows.Controls.TextBlock>(main, "StateDetail")!.Text =
            "V:  ·  450 MB free";
        Save(main, "main-unlocked.png");
        log.Add("main-unlocked.png");

        previewBroker.Status = previewBroker.Status with
        {
            MachineSecretProtection = MachineSecretProtectionProvider.Software,
            WindowsVolumeEncryption = WindowsVolumeEncryptionState.Unprotected,
        };
        await main.RefreshStatusAsync();
        FindByName<System.Windows.Controls.TextBlock>(main, "StateDetail")!.Text =
            "V:  ·  450 MB free";
        main.Width = main.MinWidth;
        main.Height = main.MinHeight;
        await SettleAsync();
        Save(main, "main-unlocked-compact.png");
        log.Add("main-unlocked-compact.png");

        var recovery = new RecoveryKeyWindow
        { WindowStartupLocation = WindowStartupLocation.Manual, Left = -3000, Top = -3000 };
        recovery.Show();
        await SettleAsync();
        Save(recovery, "recovery-key.png");
        log.Add("recovery-key.png");
        recovery.Close();

        var wizard = new WizardWindow(store, new VaultConfig(), new PreviewBroker(),
            new PreviewHello(), new PreviewInstaller())
        { WindowStartupLocation = WindowStartupLocation.Manual, Left = -3000, Top = -3000 };
        wizard.Show();
        await SettleAsync();
        FindByName<System.Windows.Controls.TextBox>(wizard, "PathBox")!.Text =
            Path.Combine(configDir, "new-preview.vhdx");
        Save(wizard, "wizard-step1.png");
        log.Add("wizard-step1.png");
        Click(wizard, "NextButton");
        await SettleAsync();
        Save(wizard, "wizard-hello.png");
        log.Add("wizard-hello.png");
        wizard.Close();

        var importWizard = new WizardWindow(store, new VaultConfig(), new PreviewBroker(),
            new PreviewHello(), new PreviewInstaller())
        { WindowStartupLocation = WindowStartupLocation.Manual, Left = -3000, Top = -3000 };
        importWizard.Show();
        await SettleAsync();
        Click(importWizard, "UseExistingButton");
        FindByName<System.Windows.Controls.TextBox>(importWizard, "PathBox")!.Text = fakeVhd;
        Click(importWizard, "NextButton");
        Click(importWizard, "NextButton");
        await SettleAsync();
        Save(importWizard, "wizard-add-this-pc.png");
        log.Add("wizard-add-this-pc.png");
        importWizard.Close();

        var acknowledgedWizard = new WizardWindow(store, new VaultConfig(), new PreviewBroker(),
            new PreviewHello(), new PreviewInstaller())
        { WindowStartupLocation = WindowStartupLocation.Manual, Left = -3000, Top = -3000 };
        acknowledgedWizard.Show();
        await SettleAsync();
        FindByName<System.Windows.Controls.TextBox>(acknowledgedWizard, "PathBox")!.Text =
            Path.Combine(configDir, "existing-preview.vhdx");
        Click(acknowledgedWizard, "NextButton");
        Click(acknowledgedWizard, "NextButton");
        var acknowledgedNext = FindByName<System.Windows.Controls.Button>(
            acknowledgedWizard, "NextButton")!;
        acknowledgedNext.IsEnabled = true;
        Click(acknowledgedWizard, "NextButton");
        FindByName<System.Windows.Controls.Border>(acknowledgedWizard,
            "AcknowledgedRecoveryPanel")!.Visibility = Visibility.Visible;
        FindByName<System.Windows.Controls.TextBlock>(acknowledgedWizard, "ProgressText")!.Text =
            "This vault already exists. VaultDrop did not generate or write a recovery key to the new filename.";
        acknowledgedNext.Content = "Verify recovery key";
        acknowledgedNext.IsEnabled = false;
        await SettleAsync();
        Save(acknowledgedWizard, "wizard-existing-recovery-proof.png");
        log.Add("wizard-existing-recovery-proof.png");
        acknowledgedWizard.Close();

        var settings = new SettingsWindow(store, config)
        { WindowStartupLocation = WindowStartupLocation.Manual, Left = -3000, Top = -3000 };
        settings.Show();
        await SettleAsync();
        Save(settings, "settings.png");
        log.Add("settings.png");
        settings.Close();

        // Font check: prove the embedded families actually resolved rather than
        // silently falling back, which is the classic "brand defined but not wired" failure.
        foreach (var key in new[] { "FontDisplay", "FontBody", "FontMono" })
        {
            var ff = (FontFamily)Application.Current.FindResource(key);
            var resolved = ff.FamilyNames.Values.FirstOrDefault() ?? "(unresolved)";
            log.Add($"font {key}: source='{ff.Source}' resolved='{resolved}' typefaces={ff.GetTypefaces().Count}");
        }

        // What family names do the embedded TTFs actually declare, and which
        // pack URI form finds them? Both matter and both are easy to get wrong.
        try
        {
            var found = Fonts.GetFontFamilies(new Uri("pack://application:,,,/VaultDrop;component/"), "./Fonts/").ToList();
            log.Add($"embedded families found: {found.Count}");
            foreach (var f in found)
                log.Add($"   name='{f.FamilyNames.Values.FirstOrDefault()}' source='{f.Source}'");
        }
        catch (Exception ex) { log.Add($"family enumeration ERROR {ex.GetType().Name}: {ex.Message}"); }

        // The decisive check: what does a real TextBlock in a real window actually
        // render with? Anything reporting a system font here means the brand did
        // not ship, whatever the resource dictionary claims.
        var product = FindByName<System.Windows.Controls.TextBlock>(main, "ProductNameText");
        var status = FindByName<System.Windows.Controls.TextBlock>(main, "StateText");
        var detail = FindByName<System.Windows.Controls.TextBlock>(main, "StateDetail");
        foreach (var (label, tb, expectedFamily) in new[]
        {
            ("product/display", product, "Archivo"),
            ("status/body", status, "IBM Plex Sans"),
            ("detail/mono", detail, "IBM Plex Mono"),
        })
        {
            if (tb is null) throw new InvalidOperationException($"Font check control missing: {label}");
            var glyphsOk = tb.FontFamily.GetTypefaces()
                .Any(t => t.TryGetGlyphTypeface(out var gt) && gt.FontUri.OriginalString.Contains("Fonts", StringComparison.OrdinalIgnoreCase));
            log.Add($"RENDERED {label}: family='{tb.FontFamily.FamilyNames.Values.FirstOrDefault()}' " +
                    $"weight={tb.FontWeight} embedded={glyphsOk}");
            if (!glyphsOk || !tb.FontFamily.FamilyNames.Values.Contains(expectedFamily))
                throw new InvalidOperationException($"Expected embedded {expectedFamily} for {label}.");
        }

        if (extra)
        {
            // Optional design checks stay outside the nine standard release images.
            Directory.CreateDirectory(Path.Combine(_outDir, "extra"));
            Click(main, "ProtectionButton");
            await SettleAsync();
            FindByName<System.Windows.Controls.TextBlock>(main, "StateDetail")!.Text = "V:  ·  450 MB free";
            Save(main, "extra/details.png");
            Click(main, "ProtectionButton");

            var folder = Path.Combine(configDir, "many");
            Directory.CreateDirectory(folder);
            for (var i = 0; i < 60; i++)
                Directory.CreateDirectory(Path.Combine(folder, $"Folder {i:00} with a long descriptive name for a personal document archive"));
            previewBroker.Status = previewBroker.Status with { Drive = folder };
            await main.RefreshStatusAsync();
            await SettleAsync();
            FindByName<System.Windows.Controls.TextBlock>(main, "StateDetail")!.Text = "V:  ·  450 MB free";
            Save(main, "extra/long-list.png");

            previewBroker.Status = previewBroker.Status with { State = VaultState.NoVault, Drive = null };
            await main.RefreshStatusAsync();
            await SettleAsync();
            Save(main, "extra/missing.png");
        }

        main.Close();
        File.WriteAllLines(Path.Combine(_outDir, "preview.log"), log);
    }

    private static T? FindByName<T>(DependencyObject root, string name) where T : FrameworkElement
    {
        for (var i = 0; i < VisualTreeHelper.GetChildrenCount(root); i++)
        {
            var child = VisualTreeHelper.GetChild(root, i);
            if (child is T t && t.Name == name) return t;
            var found = FindByName<T>(child, name);
            if (found is not null) return found;
        }
        return null;
    }

    private static void Click(Window window, string name) =>
        FindByName<System.Windows.Controls.Button>(window, name)!.RaiseEvent(
            new RoutedEventArgs(System.Windows.Controls.Primitives.ButtonBase.ClickEvent));

    private static Task SettleAsync(int ms = 350) =>
        Application.Current.Dispatcher.InvokeAsync(async () => await Task.Delay(ms),
            System.Windows.Threading.DispatcherPriority.ApplicationIdle).Task.Unwrap();

    private static void Save(Window w, string fileName)
    {
        w.UpdateLayout();
        var target = VisualTreeHelper.GetChild(w, 0) as FrameworkElement ?? w;
        var width = (int)Math.Ceiling(target.ActualWidth);
        var height = (int)Math.Ceiling(target.ActualHeight);
        var rtb = new RenderTargetBitmap(width, height, 96, 96, PixelFormats.Pbgra32);
        rtb.Render(target);
        var encoder = new PngBitmapEncoder();
        encoder.Frames.Add(BitmapFrame.Create(rtb));
        using var fs = File.Create(Path.Combine(_outDir, fileName));
        encoder.Save(fs);
    }
}
