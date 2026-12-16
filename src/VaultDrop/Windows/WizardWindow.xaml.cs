using System.ComponentModel;
using System.IO;
using System.Windows;
using System.Windows.Controls;
using Microsoft.Win32;
using VaultDrop.Core.Config;
using VaultDrop.Core.Broker;
using VaultDrop.Core.Engine;
using VaultDrop.Core.Files;
using VaultDrop.Security;

namespace VaultDrop.Windows;

public partial class WizardWindow : Window
{
    private static readonly string[] CloudMarkers = ["OneDrive", "Google Drive", "My Drive", "Dropbox"];
    private readonly ConfigStore _store;
    private readonly VaultConfig _config;
    private readonly VaultEngine? _legacyEngine;
    private readonly IVaultBrokerClient? _broker;
    private readonly IWindowsHelloCredential? _hello;
    private readonly IBrokerInstaller? _installer;
    private readonly Func<string, RecoveryKeyExportReservation> _reserveRecoveryKey =
        RecoveryKeyExporter.ReserveOwnerOnly;
    private int _step = 1;
    private string? _keyPath;
    private RecoveryKeyExportReservation? _keyReservation;
    private string? _pendingRecovery;
    private string? _recoveryDeliveryId;
    private DateTime? _createdAt;
    private bool _brokerCreateCommitStarted;
    private bool _brokerPrepared;
    private bool _createOperationRunning;
    private bool _creationCommitted;
    private bool _recoverySaved;
    private bool _recoveryAcknowledged;
    private bool _pendingRecoveryHandoffSaved;
    private bool _importExisting;
    private bool _awaitingAcknowledgedRecoveryProof;
    private bool _existingRecoveryBackupProved;
    private int _helloPreflightGeneration;
    private bool _helloPreflightPassed;

    public WizardWindow(ConfigStore store, VaultConfig config, VaultEngine engine)
    {
        InitializeComponent();
        (_store, _config, _legacyEngine) = (store, config, engine);
        HelloPanel.Visibility = Visibility.Collapsed;
        LegacyPasswordPanel.Visibility = Visibility.Visible;
        Initialise();
    }

    public WizardWindow(ConfigStore store, VaultConfig config, IVaultBrokerClient broker,
        IWindowsHelloCredential hello, IBrokerInstaller installer)
    {
        InitializeComponent();
        (_store, _config, _broker, _hello, _installer) = (store, config, broker, hello, installer);
        Initialise();
    }

    internal WizardWindow(ConfigStore store, VaultConfig config, IVaultBrokerClient broker,
        IWindowsHelloCredential hello, IBrokerInstaller installer,
        Func<string, RecoveryKeyExportReservation> reserveRecoveryKey)
        : this(store, config, broker, hello, installer) =>
        _reserveRecoveryKey = reserveRecoveryKey
            ?? throw new ArgumentNullException(nameof(reserveRecoveryKey));

    private void Initialise()
    {
        PathBox.Text = Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.UserProfile), "VaultDrop", "vault.vhdx");
        PathBox.TextChanged += (_, _) => UpdateLocationWarnings();
        ShowStep(1);
    }

    private void UpdateLocationWarnings()
    {
        CloudWarning.Visibility = CloudMarkers.Any(m =>
            PathBox.Text.Contains(m, StringComparison.OrdinalIgnoreCase))
                ? Visibility.Visible : Visibility.Collapsed;
        RemovableWarning.Visibility = IsRemovablePath(PathBox.Text)
            ? Visibility.Visible : Visibility.Collapsed;
        LocationError.Visibility = Visibility.Collapsed;
    }

    private static bool IsRemovablePath(string path)
    {
        try
        {
            var root = Path.GetPathRoot(Path.GetFullPath(path));
            if (root is null) return false;
            var systemRoot = Path.GetPathRoot(Environment.SystemDirectory);
            return new DriveInfo(root).DriveType == DriveType.Removable
                || !string.Equals(root, systemRoot, StringComparison.OrdinalIgnoreCase);
        }
        catch { return false; }
    }

    private void ShowStep(int step)
    {
        _helloPreflightGeneration++;
        _helloPreflightPassed = false;
        _step = step;
        Step1.Visibility = step == 1 ? Visibility.Visible : Visibility.Collapsed;
        Step2.Visibility = step == 2 ? Visibility.Visible : Visibility.Collapsed;
        Step3.Visibility = step == 3 ? Visibility.Visible : Visibility.Collapsed;
        Step4.Visibility = step == 4 ? Visibility.Visible : Visibility.Collapsed;
        StepLabel.Text = $"Step {step} of 4";
        StepScroll.ScrollToTop();
        Stage2.Fill = (System.Windows.Media.Brush)FindResource(step >= 2 ? "AccentBrush" : "HairlineBrush");
        Stage3.Fill = (System.Windows.Media.Brush)FindResource(step >= 3 ? "AccentBrush" : "HairlineBrush");
        Stage4.Fill = (System.Windows.Media.Brush)FindResource(step >= 4 ? "AccentBrush" : "HairlineBrush");
        StepTitle.Text = step switch
        {
            1 => _importExisting ? "Open an existing vault" : "Create your vault",
            2 => "Unlock with Windows Hello",
            3 => _importExisting ? "Add this PC" : "Save your recovery key",
            _ => "Finish setup",
        };
        // Step 4 can still fail before any vault or recovery key exists, for
        // example when a cloud-backed destination cannot enforce owner-only
        // ACLs. Keep Back visible so the error's recovery instruction is real.
        // Once creation starts or commits, the operation paths disable it.
        BackButton.Visibility = step > 1 ? Visibility.Visible : Visibility.Hidden;
        NextButton.Content = step == 4 ? "Create vault" : "Next";
        if (step == 4 && _importExisting) NextButton.Content = "Add this PC";
        NextButton.IsEnabled = true;
        if (step == 4 && !_creationCommitted && !_brokerCreateCommitStarted)
            ProgressText.Text = _importExisting
                ? "Ready to add this PC."
                : "Ready to create the vault.";
        if (step == 2 && _legacyEngine is not null) RevalidatePasswords();
        if (step == 2 && _legacyEngine is null) _ = RunHelloPreflightAsync();
        if (step == 3) UpdateKeyGate();
    }

    /// <summary>
    /// Injectable Windows Hello availability probe. The app wires this to
    /// KeyCredentialManager.IsSupportedAsync; harnesses leave it null, which
    /// skips the check, so window behaviour never depends on the test
    /// machine's Hello enrolment.
    /// </summary>
    public static Func<Task<bool>>? HelloAvailabilityProbe { get; set; }

    /// <summary>
    /// Catches the two environments where the step-4 Hello enrolment would
    /// fail with no visible reason: an elevated process (the enrolment UI
    /// cannot attach) and an account with no Hello PIN or biometric enrolled.
    /// Blocking here, with the cause spelled out, beats a dead Create click.
    /// </summary>
    private async Task RunHelloPreflightAsync()
    {
        var generation = ++_helloPreflightGeneration;
        _helloPreflightPassed = false;
        NextButton.IsEnabled = false;
        HelloPreflightText.Text = "Checking Windows Hello availability…";
        HelloPreflightText.Visibility = Visibility.Visible;
        HelloPreflightRetry.Visibility = Visibility.Collapsed;
        string? blockReason = null;
        if (Security.ElevationGuard.Probe())
        {
            blockReason = "VaultDrop is running as administrator. Windows Hello cannot enrol " +
                "from an elevated app. Close VaultDrop and start it normally (no right-click " +
                "‘Run as administrator’).";
        }
        else if (!OperatingSystem.IsWindowsVersionAtLeast(10, 0, 26100) && HelloAvailabilityProbe is not null)
        {
            blockReason = "VaultDrop needs Windows 11 version 24H2 or later for Windows Hello.";
        }
        else if (HelloAvailabilityProbe is not null)
        {
            try
            {
                if (!await HelloAvailabilityProbe())
                {
                    blockReason = "No Windows Hello PIN or biometric is set up for this account. " +
                        "Set one up in Settings > Accounts > Sign-in options, then come back and " +
                        "choose Check again.";
                }
            }
            catch
            {
                blockReason = "Windows Hello availability could not be checked. " +
                    "Confirm a PIN is set up in Settings > Accounts > Sign-in options, then choose Check again.";
            }
        }

        if (_step != 2 || generation != _helloPreflightGeneration) return;
        _helloPreflightPassed = blockReason is null;
        HelloPreflightText.Text = blockReason ?? "";
        HelloPreflightText.Visibility = blockReason is null ? Visibility.Collapsed : Visibility.Visible;
        HelloPreflightRetry.Visibility = HelloPreflightText.Visibility;
        NextButton.IsEnabled = _helloPreflightPassed;
    }

    private async void OnHelloPreflightRetry(object sender, RoutedEventArgs e) =>
        await RunHelloPreflightAsync();

    private void OnBrowseVault(object sender, RoutedEventArgs e)
    {
        if (_importExisting)
        {
            var open = new OpenFileDialog
            {
                Title = "Open an existing vault",
                Filter = "Virtual disk (*.vhdx)|*.vhdx",
                CheckFileExists = true,
                Multiselect = false,
            };
            if (open.ShowDialog(this) == true) PathBox.Text = open.FileName;
            return;
        }
        var dlg = new SaveFileDialog
        {
            Title = "Where should the vault live?",
            FileName = "vault.vhdx",
            Filter = "Virtual disk (*.vhdx)|*.vhdx",
            InitialDirectory = Environment.GetFolderPath(Environment.SpecialFolder.UserProfile),
        };
        if (dlg.ShowDialog(this) == true) PathBox.Text = dlg.FileName;
    }

    private void OnToggleExisting(object sender, RoutedEventArgs e)
    {
        _importExisting = !_importExisting;
        ShowStep(1);
        LocationIntro.Text = _importExisting
            ? "Select the locked VHDX file. You will need its recovery key to add this PC. Your other PCs will keep their access."
            : "Choose where to save your encrypted vault. It grows as you add files, up to the limit you set.";
        BrowseVaultButton.Content = _importExisting ? "Open…" : "Browse…";
        UseExistingButton.Content = _importExisting ? "Create a new vault instead" : "Open an existing vault";
        SizePanel.Visibility = _importExisting ? Visibility.Collapsed : Visibility.Visible;
        NewRecoveryPanel.Visibility = _importExisting ? Visibility.Collapsed : Visibility.Visible;
        ExistingRecoveryPanel.Visibility = _importExisting ? Visibility.Visible : Visibility.Collapsed;
        if (_importExisting) PathBox.Clear();
        else
            PathBox.Text = Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.UserProfile),
                "VaultDrop", "vault.vhdx");
        UpdateLocationWarnings();
    }

    private bool ValidateLocation()
    {
        try
        {
            var fullPath = Path.GetFullPath(PathBox.Text);
            if (!string.Equals(Path.GetExtension(fullPath), ".vhdx", StringComparison.OrdinalIgnoreCase))
                throw new InvalidOperationException("Choose a .vhdx vault file.");
            if (_importExisting && !File.Exists(fullPath))
                throw new InvalidOperationException("That existing vault file could not be found.");
            if (!_importExisting && File.Exists(fullPath))
                throw new InvalidOperationException("That file already exists. Use 'Open an existing vault' or choose a new name.");
            if (!_importExisting)
            {
                var parent = Path.GetDirectoryName(fullPath)
                    ?? throw new InvalidOperationException("Choose a vault location with a valid parent folder.");
                // This runs in the unelevated client. The privileged broker
                // independently revalidates the path and pins its identity.
                Directory.CreateDirectory(parent);
            }
            PathBox.Text = fullPath;
            LocationError.Visibility = Visibility.Collapsed;
            return true;
        }
        catch (Exception ex) when (ex is ArgumentException or NotSupportedException
            or PathTooLongException or InvalidOperationException or IOException
            or UnauthorizedAccessException)
        {
            LocationError.Text = ex.Message;
            LocationError.Visibility = Visibility.Visible;
            return false;
        }
    }

    private void OnPwChanged(object sender, RoutedEventArgs e) => RevalidatePasswords();

    private void RevalidatePasswords()
    {
        if (_step != 2) return;
        var (ok, hint) = ValidatePasswords();
        PwHint.Text = hint;
        NextButton.IsEnabled = ok;
    }

    private (bool, string) ValidatePasswords()
    {
        if (Pw1.Password.Length < 8) return (false, "At least 8 characters. Longer is stronger.");
        if (Pw1.Password != Pw2.Password) return (false, "The two entries do not match yet.");
        return (true, Pw1.Password.Length >= 16 ? "Strong length. Good." : "Acceptable. 16+ characters would be stronger.");
    }

    private void OnChooseKeyPath(object sender, RoutedEventArgs e)
    {
        var dlg = CreateRecoveryKeySaveDialog();
        if (dlg.ShowDialog(this) != true) return;
        _keyPath = dlg.FileName;
        KeyPathBox.Text = _keyPath;
        UpdateKeyGate();
    }

    private static SaveFileDialog CreateRecoveryKeySaveDialog() =>
        new()
        {
            Title = "Save the recovery key",
            FileName = "VaultDrop-recovery-key.txt",
            Filter = "Text file (*.txt)|*.txt",
            CreateTestFile = false,
        };

    private void UpdateKeyGate()
    {
        if (_step != 3) return;
        if (_importExisting)
        {
            var value = ExistingRecoveryBox.Password;
            var digits = value.Count(char.IsAsciiDigit);
            var valid = digits == 48 && value.All(c => char.IsAsciiDigit(c) || c is '-' or ' ');
            ExistingRecoveryHint.Text = valid
                ? "Recovery key length looks right."
                : "Paste all 48 digits. Spaces and hyphens are fine.";
            ExistingRecoveryHint.Foreground = valid
                ? (System.Windows.Media.Brush)FindResource("SuccessBrush")
                : (System.Windows.Media.Brush)FindResource("MutedBrush");
            NextButton.IsEnabled = valid;
            return;
        }
        var sameDrive = _keyPath is not null &&
            string.Equals(Path.GetPathRoot(Path.GetFullPath(_keyPath)),
                Path.GetPathRoot(Path.GetFullPath(PathBox.Text)), StringComparison.OrdinalIgnoreCase);
        KeyWarning.Visibility = sameDrive ? Visibility.Visible : Visibility.Collapsed;
        NextButton.IsEnabled = _keyPath is not null; // gate: no key location, no Next
    }

    private void OnExistingRecoveryChanged(object sender, RoutedEventArgs e) => UpdateKeyGate();

    private void OnAcknowledgedRecoveryChanged(object sender, RoutedEventArgs e)
    {
        if (!_awaitingAcknowledgedRecoveryProof) return;
        var valid = LooksLikeRecoveryKey(AcknowledgedRecoveryBox.Password);
        AcknowledgedRecoveryHint.Text = valid
            ? "Recovery key length looks right. VaultDrop will prove it against the locked vault."
            : "Paste all 48 digits. Spaces and hyphens are fine. No recovery key will be written to the new filename.";
        AcknowledgedRecoveryHint.Foreground = valid
            ? (System.Windows.Media.Brush)FindResource("SuccessBrush")
            : (System.Windows.Media.Brush)FindResource("MutedBrush");
        NextButton.IsEnabled = valid;
    }

    private static bool LooksLikeRecoveryKey(string value) =>
        value.Count(char.IsAsciiDigit) == 48
        && value.All(c => char.IsAsciiDigit(c) || c is '-' or ' ');

    private void OnBack(object sender, RoutedEventArgs e) => ShowStep(_step - 1);

    private async void OnNext(object sender, RoutedEventArgs e)
    {
        if (_step == 2 && _legacyEngine is null && !_helloPreflightPassed) return;
        if (_step == 1 && !ValidateLocation()) return;
        if (_step < 4) { ShowStep(_step + 1); return; }

        if (_creationCommitted)
        {
            await ContinueAfterCreationAsync();
            return;
        }

        NextButton.IsEnabled = BackButton.IsEnabled = false;
        CreateBusy.Visibility = Visibility.Visible;
        var progress = new Progress<string>(s => ProgressText.Text = s + "…");
        var sizeMb = int.Parse((string)((ComboBoxItem)SizeCombo.SelectedItem).Tag);
        try
        {
            _createOperationRunning = true;
            string? recovery = null;
            string? deliveryId = null;
            if (!_importExisting && _keyReservation is null)
            {
                try
                {
                    _keyReservation = _reserveRecoveryKey(_keyPath!);
                }
                catch (FileNotFoundException ex)
                {
                    var alternative = Path.Combine(
                        Environment.GetFolderPath(Environment.SpecialFolder.UserProfile),
                        "VaultDrop-Recovery");
                    throw new InvalidOperationException(
                        "Windows blocked VaultDrop from creating the recovery-key file. " +
                        "Controlled Folder Access can cause this in Documents or Desktop. " +
                        $"Use Back and choose another NTFS or ReFS folder, such as '{alternative}'. " +
                        "Keep ransomware protection enabled.", ex);
                }
            }
            if (_legacyEngine is not null)
            {
                recovery = await _legacyEngine.CreateVaultAsync(PathBox.Text, sizeMb, Pw1.SecurePassword, progress);
            }
            else
            {
                ProgressText.Text = "Creating the Windows Hello key…";
                var publicKey = await _hello!.GetOrEnrolAsync(this);
                if (!_brokerPrepared)
                {
                    try { await _broker!.PingAsync(); }
                    catch (BrokerClientException)
                    {
                        await _installer!.InstallAsync(this, PathBox.Text, publicKey);
                    }
                    _brokerPrepared = true;
                }
                ProgressText.Text = _importExisting
                    ? "Approve adding this PC with Windows Hello…"
                    : "Approve vault creation with Windows Hello…";
                var challenge = _importExisting
                    ? await _broker!.BeginEnrolExistingAsync()
                    : await _broker!.BeginCreateAsync();
                var payload = Convert.FromBase64String(challenge.PayloadBase64);
                byte[]? signature = null;
                try
                {
                    signature = await _hello.SignAsync(this, payload);
                    if (signature is null)
                        throw new WindowsHelloException("Windows Hello approval was cancelled. The vault was not created.");
                    if (_importExisting)
                    {
                        ProgressText.Text = "Adding this PC to the vault…";
                        await _broker.CompleteEnrolExistingAsync(challenge.Id, signature,
                            ExistingRecoveryBox.Password);
                    }
                    else
                    {
                        ProgressText.Text = "Creating and encrypting the vault…";
                        _brokerCreateCommitStarted = true;
                        var result = await _broker.CompleteCreateAsync(challenge.Id, signature, sizeMb);
                        if (result is null)
                            throw new InvalidOperationException(
                                "The broker did not return the recovery-delivery state.");
                        if (!string.IsNullOrWhiteSpace(result.VaultPath))
                            PathBox.Text = result.VaultPath;
                        if (result.RecoveryAcknowledged)
                        {
                            _creationCommitted = true;
                            _recoveryAcknowledged = true;
                            _recoveryDeliveryId = result.RecoveryDeliveryId;
                            _keyReservation?.Dispose();
                            _keyReservation = null;
                            _keyPath = null;
                            KeyPathBox.Clear();
                            _brokerCreateCommitStarted = false;
                            _createdAt = DateTime.Now;
                            _awaitingAcknowledgedRecoveryProof = true;
                            AcknowledgedRecoveryPanel.Visibility = Visibility.Visible;
                            ProgressText.Text =
                                "This vault already exists. VaultDrop did not generate or write a recovery key to the new filename.";
                            CreateBusy.Visibility = Visibility.Collapsed;
                            NextButton.Content = "Verify recovery key";
                            NextButton.IsEnabled = false;
                            return;
                        }
                        recovery = result.RecoveryPassword;
                        deliveryId = result.RecoveryDeliveryId;
                    }
                }
                finally
                {
                    System.Security.Cryptography.CryptographicOperations.ZeroMemory(payload);
                    if (signature is not null)
                        System.Security.Cryptography.CryptographicOperations.ZeroMemory(signature);
                }
            }
            _creationCommitted = true;
            _brokerCreateCommitStarted = false;
            _createdAt = DateTime.Now;
            if (_importExisting)
            {
                ExistingRecoveryBox.Clear();
            }
            else
            {
                if (string.IsNullOrWhiteSpace(recovery)
                    || (_broker is not null && !Guid.TryParseExact(deliveryId, "N", out _)))
                    throw new InvalidOperationException(
                        "The broker did not return a valid pending recovery delivery.");
                _pendingRecovery = recovery;
                _recoveryDeliveryId = deliveryId;
                ShowPendingRecovery();
            }
        }
        catch (Exception ex) when (ex is VaultOperationException or BrokerClientException
            or WindowsHelloException or InvalidOperationException or IOException
            or UnauthorizedAccessException)
        {
            if (_brokerCreateCommitStarted && !_importExisting)
            {
                CreateBusy.Visibility = Visibility.Collapsed;
                ProgressText.Text =
                    $"The create request may have completed, but recovery delivery was interrupted: {ex.Message}\n" +
                    "Retry safely. The broker will return the encrypted pending key instead of creating another vault.";
                NextButton.Content = "Retry recovery delivery";
                NextButton.IsEnabled = true;
                BackButton.IsEnabled = false;
                return;
            }
            _keyReservation?.Dispose();
            _keyReservation = null;
            CreateBusy.Visibility = Visibility.Collapsed;
            var detail = ex is VaultOperationException vaultError && !string.IsNullOrWhiteSpace(vaultError.Detail)
                ? $"\n{vaultError.Detail}" : "";
            // The stock advice must not point at the recovery key when the
            // failure had nothing to do with it — a not-ready service is a
            // plain retry, and blaming the key location sent a user backwards.
            var advice = ex is InvalidOperationException && ex.Message.Contains("unlock service")
                ? "Try again — nothing was changed."
                : "You can go back, choose another recovery-key location, and try again.";
            ProgressText.Text = $"Creation did not complete: {DescribeCreationFailure(ex)}{detail}\n{advice}";
            NextButton.IsEnabled = BackButton.IsEnabled = true;
            return;
        }
        finally { _createOperationRunning = false; }

        await ContinueAfterCreationAsync();
    }

    private string DescribeCreationFailure(Exception exception) => exception.Message;

    private async Task ContinueAfterCreationAsync()
    {
        if (_awaitingAcknowledgedRecoveryProof)
        {
            await VerifyAcknowledgedRecoveryAsync();
            return;
        }

        NextButton.IsEnabled = BackButton.IsEnabled = false;
        CreateBusy.Visibility = Visibility.Visible;
        if (!_importExisting && !_recoverySaved)
        {
            ShowPendingRecovery();
            try
            {
                ProgressText.Text = "Saving the reserved recovery-key file…";
                await _keyReservation!.CommitAsync(BuildRecoveryFile(_pendingRecovery!));
                _recoverySaved = true;
                _keyReservation.Dispose();
                _keyReservation = null;
                PendingRecoveryKeyBox.Clear();
                PendingRecoveryPanel.Visibility = Visibility.Collapsed;
                _pendingRecovery = null;
            }
            catch (Exception ex) when (ex is InvalidOperationException or IOException
                or UnauthorizedAccessException or OperationCanceledException)
            {
                CreateBusy.Visibility = Visibility.Collapsed;
                ProgressText.Text = $"The vault was created, but the recovery key was not saved: {ex.Message}\n" +
                    "The key is still shown below. Fix the destination problem, then retry the save.";
                NextButton.Content = "Retry save";
                NextButton.IsEnabled = true;
                return;
            }
        }

        if (!_importExisting && _broker is not null && !_recoveryAcknowledged)
        {
            try
            {
                if (!Guid.TryParseExact(_recoveryDeliveryId, "N", out _))
                    throw new InvalidOperationException(
                        "The recovery delivery identifier is unavailable.");
                _config.VhdPath = PathBox.Text;
                _config.PendingRecoveryDeliveryId = _recoveryDeliveryId;
                _store.Save(_config);
                _pendingRecoveryHandoffSaved = true;
            }
            catch (Exception ex) when (ex is InvalidOperationException or IOException
                or UnauthorizedAccessException)
            {
                CreateBusy.Visibility = Visibility.Collapsed;
                ProgressText.Text =
                    $"The recovery key is safely saved, but setup could not save its repair information: {ex.Message}\n" +
                    "Retry before closing so VaultDrop can recover if Windows Hello confirmation fails.";
                NextButton.Content = "Retry finish";
                NextButton.IsEnabled = true;
                return;
            }
        }

        if (!_importExisting && _broker is not null && !_recoveryAcknowledged)
        {
            try
            {
                if (!Guid.TryParseExact(_recoveryDeliveryId, "N", out _))
                    throw new InvalidOperationException(
                        "The recovery delivery identifier is unavailable.");
                ProgressText.Text = "Approve confirmation that the recovery key is safely saved…";
                var challenge = await _broker!.BeginRecoveryAcknowledgementAsync();
                var payload = Convert.FromBase64String(challenge.PayloadBase64);
                byte[]? signature = null;
                try
                {
                    signature = await _hello!.SignAsync(this, payload);
                    if (signature is null)
                        throw new WindowsHelloException(
                            "Windows Hello confirmation was cancelled. The saved recovery file is unchanged.");
                    await _broker.AcknowledgeRecoveryAsync(challenge.Id, signature,
                        _recoveryDeliveryId!);
                    _recoveryAcknowledged = true;
                }
                finally
                {
                    System.Security.Cryptography.CryptographicOperations.ZeroMemory(payload);
                    if (signature is not null)
                        System.Security.Cryptography.CryptographicOperations.ZeroMemory(signature);
                }
            }
            catch (Exception ex) when (ex is BrokerClientException or WindowsHelloException
                or InvalidOperationException or FormatException)
            {
                CreateBusy.Visibility = Visibility.Collapsed;
                ProgressText.Text =
                    $"The recovery key is safely saved, but the broker has not confirmed delivery: {ex.Message}\n" +
                    "Retry confirmation, or close and reopen VaultDrop to repair Windows Hello with the saved key. " +
                    "VaultDrop will not create or export anything again.";
                NextButton.Content = "Retry confirmation";
                NextButton.IsEnabled = true;
                return;
            }
        }

        try
        {
            _config.VhdPath = PathBox.Text;
            _config.PendingRecoveryDeliveryId = null;
            _store.Save(_config);
        }
        catch (Exception ex) when (ex is InvalidOperationException or IOException
            or UnauthorizedAccessException)
        {
            CreateBusy.Visibility = Visibility.Collapsed;
            ProgressText.Text = $"The vault and recovery key are safe, but setup could not save its configuration: {ex.Message}\n" +
                "Retry to finish setup without creating another vault.";
            NextButton.Content = "Retry finish";
            NextButton.IsEnabled = true;
            return;
        }

        ProgressText.Text = _importExisting
            ? "This PC was added. The vault is locked."
            : _existingRecoveryBackupProved
                ? "Existing vault and recovery key verified. The vault is locked."
                : "Vault created and locked.";
        DoneText.Text = _importExisting
            ? "Windows Hello on this PC can now unlock the vault. Your other enrolled PCs still work."
            : _existingRecoveryBackupProved
                ? "Your existing recovery key was proved against this vault. No recovery key was written to the new filename. Keep the existing key somewhere separate from the vault."
                : $"Recovery key saved to {_keyPath}. Store it safely, then you are done.";
        DoneText.Visibility = Visibility.Visible;
        CreateBusy.Visibility = Visibility.Collapsed;
        NextButton.Content = "Finish";
        NextButton.IsEnabled = true;
        NextButton.Click -= OnNext;
        NextButton.Click += (_, _) => DialogResult = true;
    }

    private async Task VerifyAcknowledgedRecoveryAsync()
    {
        if (_broker is null || !LooksLikeRecoveryKey(AcknowledgedRecoveryBox.Password)) return;
        NextButton.IsEnabled = false;
        CreateBusy.Visibility = Visibility.Visible;
        _createOperationRunning = true;
        try
        {
            ProgressText.Text = "Proving the existing recovery key against the locked vault…";
            VaultStatus? opened = null;
            Exception? proofFailure = null;
            try
            {
                opened = await _broker.UnlockWithRecoveryAsync(AcknowledgedRecoveryBox.Password);
                AcknowledgedRecoveryBox.Clear();
            }
            catch (Exception ex) when (ex is BrokerClientException or InvalidOperationException
                or VaultOperationException)
            {
                // A lost response can mean the broker opened the vault even though
                // the client saw a failure. Always verify a lock before allowing
                // setup to report the error or close.
                proofFailure = ex;
            }

            await LockAfterRecoveryAttemptUntilVerifiedAsync(opened is not null);
            if (proofFailure is not null) throw proofFailure;
            if (opened is null)
                throw new InvalidOperationException(
                    "The broker did not return a recovery-proof result.");
            if (opened.State is not (VaultState.Unlocked or VaultState.MountedLocked))
                throw new InvalidOperationException(
                    "The broker did not report an open vault after recovery proof.");

            AcknowledgedRecoveryPanel.Visibility = Visibility.Collapsed;
            _awaitingAcknowledgedRecoveryProof = false;
            _existingRecoveryBackupProved = true;
            _recoverySaved = true;
            await ContinueAfterCreationAsync();
        }
        catch (Exception ex) when (ex is BrokerClientException or InvalidOperationException
            or VaultOperationException)
        {
            ProgressText.Text =
                $"VaultDrop could not prove that existing recovery key: {ex.Message}\n" +
                "Check the 48 digits and retry. No recovery key has been written to the new filename.";
            NextButton.Content = "Retry recovery proof";
            NextButton.IsEnabled = true;
        }
        finally
        {
            _createOperationRunning = false;
            CreateBusy.Visibility = Visibility.Collapsed;
        }
    }

    private async Task LockAfterRecoveryAttemptUntilVerifiedAsync(bool proofConfirmed)
    {
        while (true)
        {
            try
            {
                ProgressText.Text = proofConfirmed
                    ? "Recovery key proved. Safely locking the vault…"
                    : "Recovery proof did not complete. Verifying that the vault is locked…";
                var locked = await _broker!.LockAsync();
                if (locked.State is VaultState.Unlocked or VaultState.MountedLocked)
                    throw new InvalidOperationException(
                        "VaultDrop could not verify that the vault was locked after recovery proof.");
                return;
            }
            catch (Exception ex) when (ex is BrokerClientException or InvalidOperationException
                or VaultOperationException)
            {
                ProgressText.Text =
                    $"The recovery attempt may have opened the vault, but it is still locking: {ex.Message}\n" +
                    "Keep setup open. VaultDrop will retry until the broker verifies that the vault is closed.";
                await Task.Delay(TimeSpan.FromSeconds(2));
            }
        }
    }

    private string BuildRecoveryFile(string recovery) =>
        $"VaultDrop recovery key\r\nVault: {PathBox.Text}\r\nCreated: {_createdAt:yyyy-MM-dd HH:mm}\r\n\r\n" +
        $"Recovery key:\r\n{recovery}\r\n\r\nKeep this file away from the vault. Anyone with this key can open the vault.\r\n";

    private void ShowPendingRecovery()
    {
        PendingRecoveryKeyBox.Text = _pendingRecovery;
        PendingRecoveryPanel.Visibility = Visibility.Visible;
    }

    protected override void OnClosing(CancelEventArgs e)
    {
        if (_createOperationRunning)
        {
            e.Cancel = true;
            ProgressText.Text = _awaitingAcknowledgedRecoveryProof
                ? "Recovery proof is still being safely locked. Keep setup open until the broker verifies that the vault is closed."
                : "Vault creation is still in progress. Keep setup open until the broker finishes or reports a retryable result.";
            BackButton.IsEnabled = false;
            NextButton.IsEnabled = false;
            Activate();
            return;
        }
        if (!_importExisting && !_recoverySaved
            && _creationCommitted)
        {
            if (_awaitingAcknowledgedRecoveryProof)
            {
                _keyReservation?.Dispose();
                _keyReservation = null;
                base.OnClosing(e);
                return;
            }
            e.Cancel = true;
            CreateBusy.Visibility = Visibility.Collapsed;
            ProgressText.Text =
                "Save the recovery key before closing setup. It is the only fallback if Windows Hello is unavailable.";
            if (_pendingRecovery is not null)
            {
                PendingRecoveryPanel.Visibility = Visibility.Visible;
                NextButton.Content = "Retry save";
                NextButton.IsEnabled = true;
            }
            Activate();
            return;
        }
        if (!_importExisting && _broker is not null && _creationCommitted
            && _recoverySaved && !_recoveryAcknowledged
            && !_pendingRecoveryHandoffSaved)
        {
            e.Cancel = true;
            CreateBusy.Visibility = Visibility.Collapsed;
            ProgressText.Text =
                "VaultDrop has not safely saved the recovery repair marker yet. Retry before closing setup.";
            NextButton.Content = "Retry finish";
            NextButton.IsEnabled = true;
            BackButton.IsEnabled = false;
            Activate();
            return;
        }
        _keyReservation?.Dispose();
        _keyReservation = null;
        base.OnClosing(e);
    }
}
