using System.IO;
using System.Windows;
using System.Windows.Media;
using System.Windows.Media.Animation;
using VaultDrop.Core.Config;
using VaultDrop.Core.Broker;
using VaultDrop.Core.Engine;
using VaultDrop.Core.Files;
using VaultDrop.Security;

namespace VaultDrop.Windows;

public partial class MainWindow : Window
{
    private readonly ConfigStore _store;
    private readonly VaultConfig _config;
    private readonly VaultEngine? _legacyEngine;
    private readonly IVaultBrokerClient? _broker;
    private readonly IWindowsHelloCredential? _hello;
    private readonly CopyService _copier = new();
    private VaultStatus _status = new(VaultState.Locked, null, null);
    private bool _busy;
    // One vault, one operation at a time. Without this an auto-lock tick can
    // dismount the disk while a drop is mid-copy, since both run on the dispatcher
    // and yield at every await.
    private readonly SemaphoreSlim _vaultGate = new(1, 1);

    public event Action<VaultStatus>? StatusChanged; // tray subscribes
    public event Action? Poked;                      // activity signal for auto-lock

    private System.Windows.Forms.NotifyIcon? _tray;
    private System.Windows.Forms.ToolStripItem? _traySettingsItem;
    private System.Windows.Forms.ToolStripItem? _trayLockItem;
    private System.Windows.Forms.ToolStripItem? _trayOpenItem;
    private Core.Locking.LockCountdown? _countdown;
    private System.Windows.Threading.DispatcherTimer? _timer;
    // Display only. The lock and heartbeat timer retains its own cadence.
    private readonly System.Windows.Threading.DispatcherTimer _displayTimer = new()
        { Interval = TimeSpan.FromSeconds(1) };
    private bool _autoLockTickRunning;
    private bool _autoLockPending;
    private bool _exiting;
    private volatile bool _windowsSessionLocked;

    // Vault contents panel. The watcher exists only while the vault is
    // unlocked; disposal happens before locking because an open handle on the
    // mounted root can obstruct the VHDX dismount.
    private readonly VaultContentsService _contents = new();
    private readonly System.Collections.ObjectModel.ObservableCollection<VaultRow> _entries = new();
    private FileSystemWatcher? _contentsWatcher;
    private System.Windows.Threading.DispatcherTimer? _contentsDebounce;
    private bool _contentsRefreshRunning, _contentsRefreshQueued;
    private DateTime _menuClosedAt = DateTime.MinValue;
    private DateTime _lastActivatedRefresh = DateTime.MinValue;

    /// <summary>Display row for the contents list. Read-only projection of a
    /// <see cref="VaultEntry"/>; no file content is ever read.</summary>
    public sealed class VaultRow
    {
        public required string Name { get; init; }
        public required bool IsFolder { get; init; }
        public required string FullPath { get; init; }
        public required string SizeText { get; init; }
        public required string ModifiedText { get; init; }
    }

    public MainWindow(ConfigStore store, VaultConfig config, VaultEngine engine)
    {
        InitializeComponent();
        (_store, _config, _legacyEngine) = (store, config, engine);
        Initialise(config);
    }

    public MainWindow(ConfigStore store, VaultConfig config, IVaultBrokerClient broker,
        IWindowsHelloCredential hello)
    {
        InitializeComponent();
        (_store, _config, _broker, _hello) = (store, config, broker, hello);
        Initialise(config);
    }

    private void Initialise(VaultConfig config)
    {
        MoveToggle.IsChecked = config.MoveInsteadOfCopy;
        RecoveryRepairPanel.Visibility = _broker is not null
            && !string.IsNullOrWhiteSpace(config.PendingRecoveryDeliveryId)
                ? Visibility.Visible
                : Visibility.Collapsed;
        UpdateMoveWarning();
        ContentsList.ItemsSource = _entries;
        MainMenu.Closed += (_, _) => _menuClosedAt = DateTime.UtcNow;
        InitTrayAndAutoLock();
        Loaded += async (_, _) => await StartupStatusAsync();
        // Reconnecting a vault drive must be discoverable without a restart:
        // refresh when the window regains focus, at most once every few seconds.
        Activated += async (_, _) =>
        {
            if (_busy || !IsLoaded) return;
            if ((DateTime.UtcNow - _lastActivatedRefresh).TotalSeconds < 3) return;
            _lastActivatedRefresh = DateTime.UtcNow;
            try { await RefreshStatusAsync(); }
            catch (Exception ex) when (ex is BrokerClientException or VaultOperationException)
            {
                // Focus changes must never raise dialogs; real operations surface errors.
            }
        };
        RenderControls();
    }

    private void InitTrayAndAutoLock()
    {
        _tray = new System.Windows.Forms.NotifyIcon
        {
            Visible = true,
            Text = "VaultDrop",
            Icon = Tray.TrayIconFactory.Create(locked: true),
        };
        var menu = new System.Windows.Forms.ContextMenuStrip();
        menu.Items.Add("Open VaultDrop", null, (_, _) => RestoreFromTray());
        _trayLockItem = menu.Items.Add("Lock Now", null, async (_, _) => await LockNowAsync());
        _trayOpenItem = menu.Items.Add("Open vault in Explorer", null, async (_, _) => { RestoreFromTray(); await OpenVaultAsync(); });
        _traySettingsItem = menu.Items.Add("Settings", null, (_, _) => OpenSettings());
        menu.Items.Add(new System.Windows.Forms.ToolStripSeparator());
        menu.Items.Add("Exit", null, async (_, _) => await ExitAsync());
        _tray.ContextMenuStrip = menu;
        _tray.DoubleClick += (_, _) => RestoreFromTray();

        _displayTimer.Tick += (_, _) => UpdateCountdown();
        Closed += (_, _) => _displayTimer.Stop();
        StatusChanged += s =>
        {
            _tray!.Icon = Tray.TrayIconFactory.Create(locked: s.State != VaultState.Unlocked);
            if (s.State == VaultState.Unlocked && _timer is null)
            {
                _countdown = new Core.Locking.LockCountdown(TimeSpan.FromMinutes(_config.AutoLockMinutes), DateTime.UtcNow);
                _timer = new System.Windows.Threading.DispatcherTimer { Interval = TimeSpan.FromSeconds(10) };
                _timer.Tick += async (_, _) => await AutoLockTickAsync();
                _timer.Start();
                _displayTimer.Start();
            }
            else if (s.State != VaultState.Unlocked && _timer is not null)
            {
                _displayTimer.Stop();
                _timer.Stop();
                _timer = null;
                _countdown = null;
                _autoLockPending = false;
            }
            UpdateCountdown();
        };
        Poked += () => _countdown?.Poke(DateTime.UtcNow);
        PreviewMouseMove += (_, _) => _countdown?.Poke(DateTime.UtcNow);
        PreviewKeyDown += (_, _) => _countdown?.Poke(DateTime.UtcNow);

        Closing += async (_, args) =>
        {
            if (_exiting) return;
            args.Cancel = true;
            if (_config.MinimiseToTray)
            {
                Hide();
                return;
            }
            await ExitAsync();
        };
    }

    private void UpdateCountdown()
    {
        CountdownText.Visibility = _countdown is null ? Visibility.Collapsed : Visibility.Visible;
        if (_countdown is null) return;
        var seconds = (int)Math.Ceiling(_countdown.Remaining(DateTime.UtcNow).TotalSeconds);
        CountdownText.Text = _autoLockPending || seconds == 0
            ? (_busy ? "Lock due after this operation" : "Auto-lock pending")
            : $"Auto-lock in {seconds / 60}:{seconds % 60:00}";
    }

    private async Task AutoLockTickAsync()
    {
        if (_autoLockTickRunning || _timer is null || _countdown is null) return;
        _autoLockTickRunning = true;
        try
        {
            // A due lock must run before any heartbeat. If it cannot be
            // verified, leave the broker lease to expire rather than keeping
            // an unlocked vault alive with another heartbeat.
            if (!_busy && (_autoLockPending || _countdown.ShouldLock(DateTime.UtcNow)))
            {
                _autoLockPending = true;
                if (await LockNowAsync())
                    _tray?.ShowBalloonTip(4000, "VaultDrop", "Auto-locked after inactivity.",
                        System.Windows.Forms.ToolTipIcon.Info);
                return;
            }
            // Dismissing an error dialog counts as UI activity, but it must
            // not cancel a lock that is already due and failed verification.
            if (_autoLockPending) return;
            if (_broker is not null && !_windowsSessionLocked)
            {
                try { await _broker.HeartbeatAsync(); }
                catch (BrokerClientException) { /* next status/operation shows the service error */ }
            }
        }
        finally { _autoLockTickRunning = false; }
    }

    private void RestoreFromTray()
    {
        Show();
        WindowState = WindowState.Normal;
        Activate();
    }

    private async Task ExitAsync()
    {
        if (_exiting) return;
        _exiting = true;
        var verifiedClosed = false;
        try { verifiedClosed = await LockNowAsync(); }
        catch (Exception ex)
        {
            ResultText.Text = $"Exit stopped: lock verification failed: {ex.Message}";
            ResultText.Foreground = (Brush)FindResource("DangerBrush");
        }
        if (!verifiedClosed)
        {
            _exiting = false;
            RestoreFromTray();
            if (string.IsNullOrWhiteSpace(ResultText.Text))
                ResultText.Text =
                    "Exit stopped: VaultDrop could not verify that the vault is locked and detached.";
            ResultText.Foreground = (Brush)FindResource("DangerBrush");
            MessageBox.Show(this,
                "VaultDrop could not verify that the vault is locked and detached. The app will stay open. Resolve the lock error, then try Exit again.",
                "VaultDrop did not exit", MessageBoxButton.OK, MessageBoxImage.Error);
            return;
        }
        DisposeContentsWatcher();
        if (_tray is not null) { _tray.Visible = false; _tray.Dispose(); }
        Application.Current.Shutdown();
    }

    private void OpenSettings()
    {
        RestoreFromTray();
        if (new SettingsWindow(_store, _config) { Owner = this }.ShowDialog() == true)
        {
            MoveToggle.IsChecked = _config.MoveInsteadOfCopy;
            _countdown = _countdown is null
                ? null
                : new Core.Locking.LockCountdown(TimeSpan.FromMinutes(_config.AutoLockMinutes), DateTime.UtcNow);
            if (_status.State == VaultState.Unlocked)
                StateDetail.Text = UnlockedStatusDetail();
            UpdateCountdownHint();
            UpdateCountdown();
        }
    }

    private void UpdateCountdownHint() =>
        CountdownText.ToolTip = $"Auto-lock after {_config.AutoLockMinutes} min idle. Activity in VaultDrop resets the timer. Explorer does not.";

    private async Task StartupStatusAsync()
    {
        await RefreshStatusAsync();
        if (_status.State is VaultState.Unlocked or VaultState.MountedLocked)
        {
            var answer = MessageBox.Show(this,
                "The vault was left open from a previous session. Lock it now?",
                "VaultDrop", MessageBoxButton.YesNo, MessageBoxImage.Warning);
            if (answer == MessageBoxResult.Yes) await LockNowAsync();
        }
    }

    public async Task RefreshStatusAsync()
    {
        _status = _broker is not null
            ? await _broker.GetStatusAsync()
            : await _legacyEngine!.GetStatusAsync(_config.VhdPath!);
        if (_broker is not null && !string.IsNullOrWhiteSpace(_status.VaultPath)
            && !string.Equals(_config.VhdPath, _status.VaultPath, StringComparison.OrdinalIgnoreCase))
        {
            _config.VhdPath = _status.VaultPath;
            _store.Save(_config);
        }
        var (title, detail, brush, boltsIn) = _status.State switch
        {
            VaultState.Unlocked => ("Unlocked", UnlockedStatusDetail(),
                                    (Brush)FindResource("AmberBrush"), false),
            VaultState.MountedLocked => ("Locked", "Attached to this PC",
                                    (Brush)FindResource("AccentBrush"), true),
            VaultState.NoVault => ("Unavailable", "Vault file missing", (Brush)FindResource("DangerBrush"), true),
            _ => ("Locked", Path.GetFileName(_config.VhdPath ?? ""), (Brush)FindResource("AccentBrush"), true),
        };
        StateText.Text = title;
        StateText.Foreground = brush;
        StateDetail.Text = detail;
        UpdateCountdownHint();
        UpdateSecurityPosture();
        ThrowBolts(boltsIn);
        UpdateContentsPanel();
        RenderControls();
        StatusChanged?.Invoke(_status);
    }

    private string UnlockedStatusDetail() =>
        $"{_status.Drive}  ·  {FormatBytes(_status.FreeBytes)} free";

    /// <summary>
    /// The single owner of every interactive control's enabled state and
    /// label. Both state changes and busy transitions route here, so the two
    /// can never disagree — which is exactly how the lock button previously
    /// kept its idle look on a locked vault.
    /// </summary>
    private void RenderControls()
    {
        var state = _status.State;
        var canLock = !_busy && state is VaultState.Unlocked or VaultState.MountedLocked;
        LockButton.Content = state switch
        {
            VaultState.Unlocked => "Lock Now",
            VaultState.MountedLocked => "Detach",
            _ => "Locked",
        };
        LockButton.IsEnabled = canLock;
        LockButton.Visibility = state is VaultState.Unlocked or VaultState.MountedLocked
            ? Visibility.Visible : Visibility.Collapsed;
        LockButton.Style = (Style)FindResource(state == VaultState.Unlocked ? "PrimaryButton" : "VaultButton");
        OpenButton.Style = (Style)FindResource(state == VaultState.Unlocked ? "VaultButton" : "PrimaryButton");
        // In NoVault the same button becomes the recheck path, so a
        // reconnected drive is discoverable without restarting the app.
        OpenButton.Content = state switch
        {
            VaultState.NoVault => "Check again",
            VaultState.Unlocked => "Open in Explorer",
            _ => "Unlock vault",
        };
        OpenButton.IsEnabled = !_busy;
        var recoveryAvailable = !_busy && state is VaultState.Locked or VaultState.MountedLocked;
        RecoveryButton.Visibility = state == VaultState.Unlocked ? Visibility.Collapsed : Visibility.Visible;
        RecoveryButton.IsEnabled = recoveryAvailable;
        PendingRecoveryRepairButton.IsEnabled = !_busy && state != VaultState.NoVault;
        MoveToggle.IsEnabled = !_busy;
        SettingsButton.IsEnabled = ProtectionButton.IsEnabled = !_busy;
        if (_busy) ShowProtectionDetails(false);
        if (_traySettingsItem is not null) _traySettingsItem.Enabled = !_busy;
        var missing = state == VaultState.NoVault;
        DropButton.Visibility = state == VaultState.Unlocked ? Visibility.Collapsed : Visibility.Visible;
        DropButton.IsEnabled = AddFilesButton.IsEnabled = !_busy && !missing;
        BrowseHint.Visibility = missing || _busy ? Visibility.Collapsed : Visibility.Visible;
        DropIcon.Text = missing ? "\uE7BA" : "\uE898";
        DropHint.Text = _busy ? "Working…" : missing ? "Vault file missing" : "Drop files or folders here";
        DropExplanation.Text = missing ? "Reconnect the drive, then choose Check again."
            : _busy ? "" : "Windows Hello will ask you to unlock the vault first.";
        if (_busy || missing) DragHighlight.Visibility = Visibility.Collapsed;
        MenuLockItem.IsEnabled = canLock;
        MenuOpenItem.IsEnabled = !_busy && state != VaultState.NoVault;
        MenuRecoveryItem.Visibility = RecoveryButton.Visibility;
        MenuRecoveryItem.IsEnabled = recoveryAvailable;
        MenuSettingsItem.IsEnabled = !_busy;

        if (_trayLockItem is not null) _trayLockItem.Enabled = canLock;
        if (_trayOpenItem is not null) _trayOpenItem.Enabled = !_busy && state != VaultState.NoVault;
    }

    private void UpdateSecurityPosture()
    {
        if (_broker is null)
        {
            SecurityPanel.Visibility = Visibility.Collapsed;
            return;
        }

        SecurityPanel.Visibility = Visibility.Visible;
        var machine = _status.MachineSecretProtection switch
        {
            MachineSecretProtectionProvider.Tpm => "TPM-backed local key",
            MachineSecretProtectionProvider.Software => "Software KSP local key",
            _ => "Local key provider unknown",
        };
        var windows = _status.WindowsVolumeEncryption switch
        {
            WindowsVolumeEncryptionState.Protected => "Windows drive protected",
            WindowsVolumeEncryptionState.Unprotected => "Windows drive not encrypted",
            _ => "Windows drive protection unknown",
        };
        SecuritySummary.Text = $"{machine}  ·  {windows}";

        // Static posture warnings are snoozable: the user can consciously
        // accept a known machine state for a while. The open-vault sleep note
        // is transient and actionable, so it is never part of the snooze.
        var staticWarnings = new List<string>();
        if (_status.WindowsVolumeEncryption == WindowsVolumeEncryptionState.Unprotected)
        {
            staticWarnings.Add("Windows drive not encrypted. Physical theft or offline replacement of VaultDrop's local broker is not strongly protected. Windows Hello or an extra in-app MFA prompt cannot close that offline gap.");
        }
        else if (_status.WindowsVolumeEncryption == WindowsVolumeEncryptionState.Unknown)
        {
            staticWarnings.Add("Windows drive encryption could not be confirmed. Treat this PC as unprotected until BitLocker or Device Encryption is verified.");
        }

        if (_status.MachineSecretProtection == MachineSecretProtectionProvider.Software)
        {
            staticWarnings.Add("The local wrapping key uses Windows software key storage, which is weaker than TPM-backed storage.");
        }
        else if (_status.MachineSecretProtection is null)
        {
            staticWarnings.Add("The local key-protection provider could not be confirmed.");
        }

        // A snooze only holds for the exact warning set it accepted; any
        // posture change (better or worse) voids it and the warnings return.
        var signature = string.Join("", staticWarnings);
        var snoozed = staticWarnings.Count > 0
            && _config.HostWarningsSnoozedUntilUtc is DateTime until
            && until > DateTime.UtcNow
            && string.Equals(_config.HostWarningsSnoozedSignature, signature, StringComparison.Ordinal);
        if (!snoozed && _config.HostWarningsSnoozedUntilUtc is not null
            && !string.Equals(_config.HostWarningsSnoozedSignature, signature, StringComparison.Ordinal))
        {
            _config.HostWarningsSnoozedUntilUtc = null;
            _config.HostWarningsSnoozedSignature = null;
            try { _store.Save(_config); } catch (Exception ex) when (ex is IOException or UnauthorizedAccessException) { }
        }

        var shown = new List<string>();
        if (!snoozed) shown.AddRange(staticWarnings);
        if (_status.State == VaultState.Unlocked)
        {
            shown.Add("Automatic sleep is blocked. A forced sleep or hibernation can still interrupt locking.");
        }

        SecurityWarning.Text = string.Join(Environment.NewLine + Environment.NewLine, shown);
        SecurityWarning.Visibility = shown.Count == 0
            ? Visibility.Collapsed
            : Visibility.Visible;
        SnoozeWarningsButton.Visibility = staticWarnings.Count > 0 && !snoozed
            ? Visibility.Visible
            : Visibility.Collapsed;
        SnoozedNote.Text = snoozed && _config.HostWarningsSnoozedUntilUtc is DateTime u
            ? $"Host warnings hidden until {u.ToLocalTime():d MMM}. They return early if anything changes."
            : "";
        SnoozedNote.Visibility = snoozed ? Visibility.Visible : Visibility.Collapsed;
        SleepHint.Visibility = _status.State == VaultState.Unlocked ? Visibility.Visible : Visibility.Collapsed;
        ProtectionButton.Visibility = shown.Count > 0 ? Visibility.Visible : Visibility.Collapsed;
        if (shown.Count == 0) ShowProtectionDetails(false);
        var warn = !snoozed && staticWarnings.Count > 0;
        if (warn && _status.WindowsVolumeEncryption == WindowsVolumeEncryptionState.Unprotected)
            SecuritySummary.Text += ". Enable BitLocker.";
        ProtectionIcon.Text = warn ? "\uE7BA" : "\uEA18";
        SecurityPanel.BorderBrush = (Brush)FindResource(
            !snoozed && _status.WindowsVolumeEncryption == WindowsVolumeEncryptionState.Unprotected
                ? "DangerBrush"
                : shown.Count > 0 ? "AmberBrush" : "HairlineBrush");
        ProtectionIcon.Foreground = SecuritySummary.Foreground = warn
            ? SecurityPanel.BorderBrush : (Brush)FindResource("SubtleBrush");
        _lastStaticWarningSignature = signature;
    }

    private string _lastStaticWarningSignature = "";

    private void OnProtectionDetails(object sender, RoutedEventArgs e)
    {
        ShowProtectionDetails(ProtectionDetails.Visibility != Visibility.Visible);
    }

    private void ShowProtectionDetails(bool show)
    {
        ProtectionDetails.Visibility = show ? Visibility.Visible : Visibility.Collapsed;
        MainBodyScroll.Visibility = show ? Visibility.Collapsed : Visibility.Visible;
        ProtectionButton.Content = show ? "Back to vault" : "Details";
        if (show) ProtectionDetails.ScrollToTop();
    }

    private void OnSnoozeWarnings(object sender, RoutedEventArgs e)
    {
        ShowProtectionDetails(false);
        _config.HostWarningsSnoozedUntilUtc = DateTime.UtcNow.AddDays(30);
        _config.HostWarningsSnoozedSignature = _lastStaticWarningSignature;
        try { _store.Save(_config); }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException)
        {
            ResultText.Text = $"Could not save the snooze: {ex.Message}";
            ResultText.Foreground = (Brush)FindResource("AmberBrush");
            return;
        }
        UpdateSecurityPosture();
    }

    private void UpdateContentsPanel()
    {
        if (_status.State == VaultState.Unlocked && _status.Drive is not null)
        {
            ContentsPanel.Visibility = Visibility.Visible;
            EnsureContentsWatcher(_status.Drive + @"\");
            _ = RefreshContentsAsync();
        }
        else
        {
            ContentsPanel.Visibility = Visibility.Collapsed;
            DisposeContentsWatcher();
            // No vault names may linger on screen or in the visual tree after
            // lock, same hygiene as clearing ResultText.
            _entries.Clear();
            ContentsCount.Text = "";
        }
    }

    private void EnsureContentsWatcher(string root)
    {
        if (_contentsWatcher is not null) return;
        // Degrade to no-watcher mode on any failure: the status-refresh choke
        // points and the post-drop refresh still keep the list correct, and
        // harness environments use drive letters that do not exist.
        try
        {
            if (!Directory.Exists(root)) return;
            var watcher = new FileSystemWatcher(root)
            {
                IncludeSubdirectories = false,
                NotifyFilter = NotifyFilters.FileName | NotifyFilters.DirectoryName
                    | NotifyFilters.LastWrite | NotifyFilters.Size,
            };
            void OnAnyChange(object? _, object __) => Dispatcher.InvokeAsync(BumpContentsDebounce);
            watcher.Created += (s, a) => OnAnyChange(s, a);
            watcher.Deleted += (s, a) => OnAnyChange(s, a);
            watcher.Renamed += (s, a) => OnAnyChange(s, a);
            watcher.Changed += (s, a) => OnAnyChange(s, a);
            watcher.Error += (s, a) => OnAnyChange(s, a);
            watcher.EnableRaisingEvents = true;
            _contentsWatcher = watcher;
        }
        catch (Exception ex) when (ex is IOException or ArgumentException
            or FileNotFoundException or UnauthorizedAccessException)
        {
        }
    }

    private void BumpContentsDebounce()
    {
        // Explorer-side bursts (a multi-file paste) cost one enumeration, not one each.
        _contentsDebounce ??= CreateContentsDebounce();
        _contentsDebounce.Stop();
        _contentsDebounce.Start();
    }

    private System.Windows.Threading.DispatcherTimer CreateContentsDebounce()
    {
        var timer = new System.Windows.Threading.DispatcherTimer
        {
            Interval = TimeSpan.FromMilliseconds(400),
        };
        timer.Tick += async (_, _) =>
        {
            timer.Stop();
            await RefreshContentsAsync();
        };
        return timer;
    }

    private void DisposeContentsWatcher()
    {
        _contentsWatcher?.Dispose();
        _contentsWatcher = null;
        _contentsDebounce?.Stop();
        _contentsDebounce = null;
    }

    /// <summary>
    /// Re-enumerates the vault root. Deliberately does NOT take _vaultGate: it
    /// is read-only, and the drop pipeline holds the gate when it triggers a
    /// refresh, so taking it here would deadlock.
    /// </summary>
    private async Task RefreshContentsAsync()
    {
        if (_contentsRefreshRunning) { _contentsRefreshQueued = true; return; }
        _contentsRefreshRunning = true;
        try
        {
            do
            {
                _contentsRefreshQueued = false;
                if (_status.State != VaultState.Unlocked || _status.Drive is null) return;
                var entries = await _contents.ListRootAsync(_status.Drive + @"\");
                // The lock can land mid-enumeration; stale names must not repaint.
                if (_status.State != VaultState.Unlocked) return;
                _entries.Clear();
                foreach (var entry in entries)
                {
                    _entries.Add(new VaultRow
                    {
                        Name = entry.Name,
                        IsFolder = entry.IsFolder,
                        FullPath = entry.FullPath,
                        SizeText = entry.IsFolder ? "–" : FormatBytes(entry.SizeBytes),
                        ModifiedText = entry.ModifiedLocal.ToString("yyyy-MM-dd HH:mm"),
                    });
                }
                ContentsCount.Text = _entries.Count == 1 ? "1 item" : $"{_entries.Count} items";
                ContentsEmpty.Visibility = _entries.Count == 0 ? Visibility.Visible : Visibility.Collapsed;
                ContentsList.Visibility = _entries.Count == 0 ? Visibility.Collapsed : Visibility.Visible;
            } while (_contentsRefreshQueued);
        }
        finally { _contentsRefreshRunning = false; }
    }

    private void OnContentsDoubleClick(object sender, System.Windows.Input.MouseButtonEventArgs e)
    {
        RevealSelectedItem();
    }

    private void OnContentsKeyDown(object sender, System.Windows.Input.KeyEventArgs e)
    {
        if (e.Key != System.Windows.Input.Key.Enter) return;
        e.Handled = true;
        RevealSelectedItem();
    }

    private void RevealSelectedItem()
    {
        if (_busy || _status.State != VaultState.Unlocked) return;
        // Reveal, never launch: running a dropped file's shell handler would
        // turn a storage app into a launcher for content it cannot vouch for.
        // Explorer keeps the launch decision and mark-of-the-web behaviour.
        Poked?.Invoke();
        if (ContentsList.SelectedItem is not VaultRow row || _status.Drive is null) return;
        if (row.FullPath.Contains('"')) return;
        var rootFull = Path.GetFullPath(_status.Drive + @"\");
        if (!Path.GetFullPath(row.FullPath).StartsWith(rootFull, StringComparison.OrdinalIgnoreCase)) return;
        var arguments = row.IsFolder ? $"\"{row.FullPath}\"" : $"/select,\"{row.FullPath}\"";
        System.Diagnostics.Process.Start(
            new System.Diagnostics.ProcessStartInfo("explorer.exe", arguments) { UseShellExecute = true });
    }

    private void OnMenuButton(object sender, RoutedEventArgs e)
    {
        // Clicking the button while its menu is open dismisses on mouse-down
        // and would reopen on mouse-up; the timestamp guard kills the flicker.
        if ((DateTime.UtcNow - _menuClosedAt).TotalMilliseconds < 250) return;
        MainMenu.PlacementTarget = MenuButton;
        MainMenu.Placement = System.Windows.Controls.Primitives.PlacementMode.Bottom;
        MainMenu.IsOpen = true;
    }

    private void OnMenuSettings(object sender, RoutedEventArgs e) => OpenSettings();
    private async void OnMenuExit(object sender, RoutedEventArgs e) => await ExitAsync();

    private void ThrowBolts(bool seated)
    {
        // Signature detail: bolts slide home on lock, withdraw left on unlock
        // behind the circular door.
        var to = seated ? 0 : -24;
        foreach (var (t, delayMs) in new[] { (Bolt1T, 0), (Bolt2T, 60), (Bolt3T, 120) })
        {
            if (!SystemParameters.ClientAreaAnimation)
            {
                t.BeginAnimation(TranslateTransform.XProperty, null);
                t.X = to;
                continue;
            }
            var anim = new DoubleAnimation(to, TimeSpan.FromMilliseconds(220))
            {
                BeginTime = TimeSpan.FromMilliseconds(delayMs),
                EasingFunction = new CubicEase { EasingMode = EasingMode.EaseOut },
            };
            t.BeginAnimation(TranslateTransform.XProperty, anim);
        }
    }

    private static string FormatBytes(long? b) => b switch
    {
        null => "?",
        >= 1L << 30 => $"{b.Value / (double)(1L << 30):0.#} GB",
        >= 1L << 20 => $"{b.Value / (double)(1L << 20):0.#} MB",
        _ => $"{b.Value / 1024.0:0.#} KB",
    };

    private async Task<bool> EnsureUnlockedAsync()
    {
        await RefreshStatusAsync();
        if (_status.State == VaultState.Unlocked) return true;
        if (_status.State == VaultState.NoVault)
        {
            MessageBox.Show(this,
                _broker is not null
                    ? "The drive containing the vault is not connected, or the VHDX has moved. Connect the drive and try again."
                    : "The vault file is missing.",
                "VaultDrop", MessageBoxButton.OK, MessageBoxImage.Error);
            return false;
        }
        if (_broker is not null) return await UnlockWithWindowsHelloAsync();

        // Legacy test-only path. Production uses the broker and Windows Hello.
        // stays without a drive letter while locked, so Windows never raises its
        // own BitLocker prompt competing with ours for the password.
        var mountPoint = await _legacyEngine!.MountAsync(_config.VhdPath!);

        string? error = null;
        while (true)
        {
            var prompt = new PasswordPromptWindow("Unlock the vault", "Enter your vault password.") { Owner = this };
            if (error is not null) prompt.ShowError(error);
            if (prompt.ShowDialog() != true) return false;
            try
            {
                await _legacyEngine.UnlockAsync(mountPoint, prompt.Result!);
                await _legacyEngine.AssignDriveLetterAsync(_config.VhdPath!);
                await RefreshStatusAsync();
                Poked?.Invoke();
                return true;
            }
            catch (WrongPasswordException ex) { error = ex.Message; }
        }
    }

    public void SetWindowsSessionLocked(bool locked) => _windowsSessionLocked = locked;

    private async Task<bool> UnlockWithWindowsHelloAsync()
    {
        try
        {
            var status = await new WindowsHelloUnlockWorkflow(_broker!, _hello!)
                .RunAsync(this);
            if (status is null) return false;
            _status = status;
            ClearPendingRecoveryReminder();
            await RefreshStatusAsync();
            Poked?.Invoke();
            return true;
        }
        catch (Exception ex) when (ex is WindowsHelloException or BrokerClientException)
        {
            var useRecovery = MessageBox.Show(this,
                $"{ex.Message}\n\nUse the 48-digit recovery key instead?",
                "VaultDrop", MessageBoxButton.YesNo, MessageBoxImage.Warning);
            return useRecovery == MessageBoxResult.Yes && await RecoverAsync();
        }
    }

    private async void OnChooseFiles(object sender, RoutedEventArgs e)
    {
        if (_busy || _status.State == VaultState.NoVault) return;
        var picker = new Microsoft.Win32.OpenFileDialog
        {
            Title = "Add files to VaultDrop",
            Multiselect = true,
            AddToRecent = false,
            DereferenceLinks = false,
            CheckFileExists = true,
        };
        if (picker.ShowDialog(this) == true)
            await HandleDropAsync(picker.FileNames);
    }

    private void OnDragLeave(object sender, DragEventArgs e) => DragHighlight.Visibility = Visibility.Collapsed;

    private void OnDragOver(object sender, DragEventArgs e)
    {
        e.Effects = !_busy && MainBodyScroll.IsVisible && _status.State != VaultState.NoVault
            && e.Data.GetDataPresent(DataFormats.FileDrop)
                ? DragDropEffects.Copy
                : DragDropEffects.None;
        DragHint.Text = MoveToggle.IsChecked == true ? "Release to move into the vault" : "Release to copy into the vault";
        DragHighlight.Visibility = e.Effects == DragDropEffects.Copy ? Visibility.Visible : Visibility.Collapsed;
        e.Handled = true;
    }

    private async void OnDrop(object sender, DragEventArgs e)
    {
        DragHighlight.Visibility = Visibility.Collapsed;
        if (!MainBodyScroll.IsVisible || e.Data.GetData(DataFormats.FileDrop) is not string[] paths || paths.Length == 0) return;
        await HandleDropAsync(paths);
    }

    /// <summary>
    /// The whole drop pipeline. Separate from the event handler so it can be
    /// driven without a physical drag, which no test harness can synthesise.
    /// </summary>
    public async Task HandleDropAsync(string[] paths)
    {
        if (_busy || _status.State == VaultState.NoVault || paths.Length == 0) return;
        Poked?.Invoke();
        await _vaultGate.WaitAsync();
        try
        {
            SetBusy(true);
            if (!await EnsureUnlockedAsync()) return;

            var needed = CopyService.MeasureBytes(paths, _config.VhdPath);
            if (_status.FreeBytes is long free && needed > free)
            {
                MessageBox.Show(this,
                    $"Not enough space in the vault: need {FormatBytes(needed)}, only {FormatBytes(free)} free. Nothing was copied.",
                    "VaultDrop", MessageBoxButton.OK, MessageBoxImage.Warning);
                return;
            }

            var move = MoveToggle.IsChecked == true;
            var results = await _copier.CopyAsync(paths, _status.Drive! + @"\", move,
                forbiddenPath: _config.VhdPath);
            var okCount = results.Count(r => r.Verified);
            var bytes = results.Where(r => r.Verified).Sum(r => r.Bytes);
            var problems = results.Where(r => r.Error is not null).ToList();
            var moved = results.Count(r => r.SourceDeleted);
            ResultText.Text = $"{okCount} file{(okCount == 1 ? "" : "s")} secured · {FormatBytes(bytes)}"
                + (move ? $" · {moved} original{(moved == 1 ? "" : "s")} ordinarily deleted" : "")
                + (problems.Count > 0
                    ? $"\n{problems.Count} issue(s): {string.Join("; ", problems.Select(p => $"{Path.GetFileName(p.Source)}: {p.Error}"))}"
                    : "");
            ResultText.Foreground = (Brush)FindResource(problems.Count > 0 ? "AmberBrush" : "SuccessBrush");
            await RefreshStatusAsync();
            // Belt-and-braces over the watcher: our own copies must be listed
            // by the time the drop pipeline reports done.
            await RefreshContentsAsync();
        }
        catch (VaultOperationException ex)
        {
            MessageBox.Show(this, $"{ex.Message}\n\nDetails:\n{ex.Detail}", "VaultDrop", MessageBoxButton.OK, MessageBoxImage.Error);
        }
        catch (BrokerClientException ex)
        {
            MessageBox.Show(this, ex.Message, "VaultDrop", MessageBoxButton.OK, MessageBoxImage.Error);
        }
        finally { SetBusy(false); _vaultGate.Release(); }
    }

    private void SetBusy(bool busy)
    {
        _busy = busy;
        Busy.Visibility = busy ? Visibility.Visible : Visibility.Collapsed;
        RenderControls();
    }

    public async Task<bool> LockNowAsync()
    {
        await _vaultGate.WaitAsync();
        try
        {
            SetBusy(true);
            // Watcher first: an open handle on the mounted root can obstruct
            // the VHDX dismount that locking is about to perform.
            DisposeContentsWatcher();
            if (_status.State is VaultState.Unlocked or VaultState.MountedLocked)
            {
                if (_broker is not null)
                {
                    try { _status = await _broker.LockAsync(); }
                    catch (BrokerClientException ex)
                    {
                        MessageBox.Show(this, ex.Message, "VaultDrop", MessageBoxButton.OK, MessageBoxImage.Error);
                    }
                }
                else
                {
                    try
                    {
                        if (_status.Drive is null)
                            await _legacyEngine!.DetachAsync(_config.VhdPath!);
                        else
                            await _legacyEngine!.LockAsync(_status.Drive, _config.VhdPath!);
                    }
                    catch (VaultOperationException ex)
                    {
                        MessageBox.Show(this, $"{ex.Message}\n\nDetails:\n{ex.Detail}", "VaultDrop", MessageBoxButton.OK, MessageBoxImage.Error);
                    }
                }
            }
            ResultText.Text = "";
            try { await RefreshStatusAsync(); }
            catch (BrokerClientException ex)
            {
                MessageBox.Show(this,
                    $"{ex.Message}\n\nVaultDrop could not verify that the vault is closed.",
                    "VaultDrop", MessageBoxButton.OK, MessageBoxImage.Error);
                return false;
            }
            catch (VaultOperationException ex)
            {
                MessageBox.Show(this,
                    $"{ex.Message}\n\nDetails:\n{ex.Detail}\n\nVaultDrop could not verify that the vault is closed.",
                    "VaultDrop", MessageBoxButton.OK, MessageBoxImage.Error);
                return false;
            }
            return _status.State is VaultState.Locked or VaultState.NoVault;
        }
        finally { SetBusy(false); _vaultGate.Release(); }
    }

    public async Task OpenVaultAsync()
    {
        Poked?.Invoke();
        await _vaultGate.WaitAsync();
        try
        {
            SetBusy(true);
            if (!await EnsureUnlockedAsync()) return;
            System.Diagnostics.Process.Start(
                new System.Diagnostics.ProcessStartInfo("explorer.exe", _status.Drive!) { UseShellExecute = true });
        }
        catch (VaultOperationException ex)
        {
            MessageBox.Show(this, $"{ex.Message}\n\nDetails:\n{ex.Detail}", "VaultDrop", MessageBoxButton.OK, MessageBoxImage.Error);
        }
        catch (BrokerClientException ex)
        {
            MessageBox.Show(this, ex.Message, "VaultDrop", MessageBoxButton.OK, MessageBoxImage.Error);
        }
        finally { SetBusy(false); _vaultGate.Release(); }
    }

    private async void OnLock(object sender, RoutedEventArgs e) => await LockNowAsync();
    private async void OnOpen(object sender, RoutedEventArgs e) => await OpenVaultAsync();

    // Recovery from the UI is busy-gated here, not inside RecoverAsync: the
    // Hello-failure fallback calls RecoverAsync while a drop already holds
    // busy, and that nested path must stay callable.
    private async void OnRecovery(object sender, RoutedEventArgs e)
    {
        if (_busy) return;
        SetBusy(true);
        try { await RecoverAsync(); }
        finally { SetBusy(false); }
    }

    private async void OnPendingRecoveryRepair(object sender, RoutedEventArgs e)
    {
        if (_busy) return;
        SetBusy(true);
        try { await RecoverAsync(forceReenrolment: true); }
        finally { SetBusy(false); }
    }

    private async Task<bool> RecoverAsync(bool forceReenrolment = false)
    {
        if (_broker is null)
        {
            MessageBox.Show(this, "Recovery is available in the Windows Hello build.",
                "VaultDrop", MessageBoxButton.OK, MessageBoxImage.Information);
            return false;
        }

        var dialog = new RecoveryKeyWindow { Owner = this };
        if (forceReenrolment)
        {
            dialog.UnlockOnlyButton.IsDefault = false;
            dialog.UnlockOnlyButton.Visibility = Visibility.Collapsed;
            dialog.RecoveryInstructions.Text = "To finish recovery, enter your 48-digit key and choose Unlock and re-enrol Hello. This replaces the Hello credential on this PC.";
        }
        if (dialog.ShowDialog() != true) return false;
        try
        {
            if (forceReenrolment && dialog.Choice != RecoveryChoice.ReenrolWindowsHello) return false;
            if (dialog.Choice == RecoveryChoice.UnlockOnly)
            {
                _status = await _broker.UnlockWithRecoveryAsync(dialog.RecoveryPassword);
            }
            else
            {
                var workflow = new RecoveryReenrolmentWorkflow(_broker, _hello!);
                _status = string.IsNullOrWhiteSpace(_config.PendingRecoveryDeliveryId)
                    ? await workflow.RunAsync(this, dialog.RecoveryPassword)
                    : await workflow.RepairPendingRecoveryAsync(this,
                        dialog.RecoveryPassword, _config.PendingRecoveryDeliveryId);
                ClearPendingRecoveryReminder();
            }
            await RefreshStatusAsync();
            return _status.State == VaultState.Unlocked;
        }
        catch (Exception ex) when (ex is BrokerClientException or WindowsHelloException)
        {
            MessageBox.Show(this, ex.Message, "VaultDrop recovery",
                MessageBoxButton.OK, MessageBoxImage.Error);
            return false;
        }
        finally { dialog.ClearRecoveryPassword(); }
    }

    private void ClearPendingRecoveryReminder()
    {
        if (string.IsNullOrWhiteSpace(_config.PendingRecoveryDeliveryId)) return;
        var pendingRecoveryDeliveryId = _config.PendingRecoveryDeliveryId;
        _config.PendingRecoveryDeliveryId = null;
        RecoveryRepairPanel.Visibility = Visibility.Collapsed;
        try { _store.Save(_config); }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException)
        {
            _config.PendingRecoveryDeliveryId = pendingRecoveryDeliveryId;
            RecoveryRepairPanel.Visibility = Visibility.Visible;
            ResultText.Text =
                $"Windows Hello was repaired, but the local reminder could not be cleared: {ex.Message}";
            ResultText.Foreground = (Brush)FindResource("AmberBrush");
        }
    }

    private void OnMoveToggled(object sender, RoutedEventArgs e)
    {
        UpdateMoveWarning();
        if (!IsLoaded) return;
        _config.MoveInsteadOfCopy = MoveToggle.IsChecked == true;
        _store.Save(_config);
    }

    private void UpdateMoveWarning()
    {
        var move = MoveToggle.IsChecked == true;
        MoveWarning.Visibility = move ? Visibility.Visible : Visibility.Collapsed;
        CopyHint.Text = move ? "Verify before deleting originals." : "Each copy is verified. Originals stay in place.";
    }
}
