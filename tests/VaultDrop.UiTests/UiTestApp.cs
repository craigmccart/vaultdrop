// Drives the real VaultDrop windows through the manual test checklist.
// Runs in-process with a scripted engine, so no admin, no real vault and no
// physical mouse. What it exercises is the actual window code, not a stand-in.
using System.IO;
using System.Runtime.Versioning;
using System.Windows;
using System.Windows.Controls;
using System.Windows.Threading;
using VaultDrop.Core.Config;
using VaultDrop.Core.Broker;
using VaultDrop.Core.Engine;
using VaultDrop.Core.Files;
using VaultDrop.Security;
using VaultDrop.Windows;

namespace VaultDrop.UiTests;

[SupportedOSPlatform("windows10.0.10240")]
public static class UiTestApp
{
    /// <summary>
    /// Engine backed by canned replies. PowerShell scripts reach the runner
    /// base64-encoded in the arguments, so they are decoded here and handed to
    /// the test as readable script text alongside whatever went in on stdin.
    /// </summary>
    private sealed class ScriptedRunner : IProcessRunner
    {
        public Func<string, string, ProcessResult>? Handler;
        public string Status = "{\"state\":\"Locked\"}";

        public Task<ProcessResult> RunAsync(string file, string args, string? stdin = null, CancellationToken ct = default)
        {
            var script = Decode(args);
            if (script.Length == 0 && stdin is not null) script = stdin; // diskpart takes its script on stdin
            return Task.FromResult(Handler?.Invoke(script, stdin ?? "") ?? new ProcessResult(0, Status, ""));
        }

        private static string Decode(string args)
        {
            const string flag = "-EncodedCommand ";
            var at = args.IndexOf(flag, StringComparison.OrdinalIgnoreCase);
            if (at < 0) return "";
            var b64 = args[(at + flag.Length)..].Trim();
            try { return System.Text.Encoding.Unicode.GetString(Convert.FromBase64String(b64)); }
            catch { return ""; }
        }
    }

    private sealed class FakeHello : IWindowsHelloCredential
    {
        public int ReplaceCalls { get; private set; }
        public int SignCalls { get; private set; }
        public int? FailOnSignCall { get; set; }
        public Action? BeforePrepareReplacement { get; set; }
        public string ActiveCredential { get; private set; } = "original";
        public string? PendingCredential { get; private set; }

        public Task<byte[]> GetOrEnrolAsync(Window owner) => Task.FromResult(new byte[] { 1, 2, 3 });
        public IReadOnlyList<WindowsHelloCredentialSlot> GetUnlockCandidates() =>
            PendingCredential is null
                ? [WindowsHelloCredentialSlot.A]
                : [WindowsHelloCredentialSlot.B, WindowsHelloCredentialSlot.A];
        public Task<PreparedWindowsHelloCredential> PrepareReplacementAsync(Window owner)
        {
            BeforePrepareReplacement?.Invoke();
            if (PendingCredential is null)
            {
                ReplaceCalls++;
                PendingCredential = "replacement";
            }
            return Task.FromResult(new PreparedWindowsHelloCredential(
                WindowsHelloCredentialSlot.B, new byte[] { 4, 5, 6 }));
        }
        public Task<byte[]?> SignAsync(Window owner, byte[] payload,
            WindowsHelloCredentialSlot? slot = null)
        {
            SignCalls++;
            if (SignCalls == FailOnSignCall)
                throw new WindowsHelloException(
                    "The enrolled Windows Hello key was reset before recovery confirmation.");
            return Task.FromResult<byte[]?>(new byte[] { 7, 8, 9 });
        }
        public Task CommitReplacementAsync(PreparedWindowsHelloCredential replacement)
        {
            ActiveCredential = PendingCredential ?? ActiveCredential;
            PendingCredential = null;
            return Task.CompletedTask;
        }
        public Task CancelReplacementAsync(PreparedWindowsHelloCredential replacement)
        {
            PendingCredential = null;
            return Task.CompletedTask;
        }
        public Task ConfirmActiveAsync(WindowsHelloCredentialSlot slot) => Task.CompletedTask;
    }

    private sealed class FakeInstaller : IBrokerInstaller
    {
        public string? InstalledPath { get; private set; }
        public Task InstallAsync(Window owner, string vhdPath, byte[] helloPublicKey,
            CancellationToken cancellationToken = default)
        {
            InstalledPath = vhdPath;
            return Task.CompletedTask;
        }
    }

    private sealed class FakeWindowsHelloPlatform : IWindowsHelloPlatform
    {
        public const string SlotAName = "VaultDrop.WindowsHello.v1";
        public const string SlotBName = "VaultDrop.WindowsHello.v2";
        private readonly Dictionary<string, byte[]> _keys = new(StringComparer.Ordinal);

        public List<string> SignedCredentials { get; } = new();
        public Action<string>? BeforeDelete { get; set; }

        public void Seed(string credentialName, byte[] publicKey) =>
            _keys[credentialName] = publicKey.ToArray();

        public void Remove(string credentialName) => _keys.Remove(credentialName);

        public bool Contains(string credentialName) => _keys.ContainsKey(credentialName);

        public Task<bool> IsSupportedAsync() => Task.FromResult(true);

        public Task<byte[]?> TryGetPublicKeyAsync(string credentialName) =>
            Task.FromResult(_keys.TryGetValue(credentialName, out var key)
                ? key.ToArray()
                : null);

        public Task<byte[]> CreateOrReplaceAsync(Window owner, string credentialName)
        {
            var key = credentialName == SlotAName
                ? new byte[] { 1, 2, 3 }
                : new byte[] { 4, 5, 6 };
            _keys[credentialName] = key;
            return Task.FromResult(key.ToArray());
        }

        public Task<byte[]?> SignAsync(Window owner, string credentialName, byte[] payload)
        {
            SignedCredentials.Add(credentialName);
            if (!_keys.ContainsKey(credentialName))
                throw new WindowsHelloException("The requested test credential is unavailable.");
            return Task.FromResult<byte[]?>(credentialName == SlotAName
                ? new byte[] { 0xA1 }
                : new byte[] { 0xB2 });
        }

        public Task DeleteAsync(string credentialName)
        {
            BeforeDelete?.Invoke(credentialName);
            _keys.Remove(credentialName);
            return Task.CompletedTask;
        }
    }

    private sealed class FakeBroker : IVaultBrokerClient
    {
        public int CreateCompletions { get; private set; }
        public int PhysicalCreates { get; private set; }
        public int RecoveryAcknowledgements { get; private set; }
        public int ExistingEnrolments { get; private set; }
        public int PhysicalExistingEnrolments { get; private set; }
        public int ExistingEnrolmentProofs { get; private set; }
        public string? RecoveryPassword { get; private set; }
        public int RecoveryUnlocks { get; private set; }
        public int RecoveryReenrolments { get; private set; }
        public int PendingRecoveryRepairs { get; private set; }
        public string? LastRecoveryRepairDeliveryId { get; private set; }
        public int BrokerLocks { get; private set; }
        public int Heartbeats { get; private set; }
        public Action? BeforeCreateCompletion { get; set; }
        public Action? BeforeRecoveryAcknowledgement { get; set; }
        public Action? AfterFirstExistingEnrolmentCommit { get; set; }
        public TaskCompletionSource<bool>? CreateGate { get; set; }
        public TaskCompletionSource<bool>? LockEntered { get; set; }
        public TaskCompletionSource<bool>? LockGate { get; set; }
        public bool BrokerAvailable { get; set; }
        public bool ReturnNullCreateOnce { get; set; }
        public bool DisconnectAfterCreateOnce { get; set; }
        public bool DisconnectAfterAcknowledgementOnce { get; set; }
        public bool DisconnectAfterExistingEnrolmentOnce { get; set; }
        public bool DisconnectAfterPendingRecoveryRepairOnce { get; set; }
        public bool DisconnectAfterRecoveryUnlockOnce { get; set; }
        public string? AlreadyAcknowledgedVaultPath { get; set; }
        public Exception? AcknowledgementFailure { get; set; }
        public Exception? RecoveryFailure { get; set; }
        public Exception? ReenrolFailure { get; set; }
        public Exception? LockFailure { get; set; }
        public VaultStatus Status { get; set; } =
            new(VaultState.Locked, null, null);

        private static BrokerChallenge Challenge(BrokerOperation operation) => new(
            Guid.NewGuid().ToString("N"), operation, DateTimeOffset.UtcNow.AddMinutes(1),
            Convert.ToBase64String(new byte[] { 10, 11, 12 }));

        private CreateVaultResult? _pendingCreate;
        private bool _existingEnrolmentCommitted;

        public Task PingAsync(CancellationToken cancellationToken = default) =>
            BrokerAvailable
                ? Task.CompletedTask
                : Task.FromException(new BrokerClientException(
                    BrokerErrorCodes.OperationFailed, "The test broker is not installed yet."));
        public Task<VaultStatus> GetStatusAsync(CancellationToken cancellationToken = default) =>
            Task.FromResult(Status);
        public Task<BrokerChallenge> BeginCreateAsync(CancellationToken cancellationToken = default) =>
            Task.FromResult(Challenge(BrokerOperation.CreateVault));
        public async Task<CreateVaultResult> CompleteCreateAsync(string challengeId, byte[] signature, int sizeMb,
            CancellationToken cancellationToken = default)
        {
            CreateCompletions++;
            if (AlreadyAcknowledgedVaultPath is not null)
                return new CreateVaultResult(null,
                    "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb",
                    AlreadyAcknowledgedVaultPath,
                    RecoveryAcknowledged: true);
            if (_pendingCreate is null)
            {
                PhysicalCreates++;
                _pendingCreate = new CreateVaultResult(
                    "111111-222222-333333-444444-555555-666666-777777-888888",
                    "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa");
            }
            BeforeCreateCompletion?.Invoke();
            if (CreateGate is not null)
                await CreateGate.Task.WaitAsync(cancellationToken);
            if (ReturnNullCreateOnce)
            {
                ReturnNullCreateOnce = false;
                return null!;
            }
            if (DisconnectAfterCreateOnce)
            {
                DisconnectAfterCreateOnce = false;
                throw new BrokerClientException(BrokerErrorCodes.OperationFailed,
                    "The response connection closed after commit.");
            }
            return _pendingCreate;
        }
        public Task<BrokerChallenge> BeginRecoveryAcknowledgementAsync(
            CancellationToken cancellationToken = default) =>
            Task.FromResult(Challenge(BrokerOperation.AcknowledgeRecovery));
        public Task AcknowledgeRecoveryAsync(string challengeId, byte[] signature,
            string recoveryDeliveryId, CancellationToken cancellationToken = default)
        {
            RecoveryAcknowledgements++;
            BeforeRecoveryAcknowledgement?.Invoke();
            if (AcknowledgementFailure is not null)
                return Task.FromException(AcknowledgementFailure);
            _pendingCreate = new CreateVaultResult(null, recoveryDeliveryId,
                RecoveryAcknowledged: true);
            if (DisconnectAfterAcknowledgementOnce)
            {
                DisconnectAfterAcknowledgementOnce = false;
                return Task.FromException(new BrokerClientException(
                    BrokerErrorCodes.OperationFailed,
                    "The acknowledgement response was lost after commit."));
            }
            return Task.CompletedTask;
        }
        public Task<BrokerChallenge> BeginEnrolExistingAsync(CancellationToken cancellationToken = default) =>
            Task.FromResult(Challenge(BrokerOperation.EnrolExistingVault));
        public Task<VaultStatus> CompleteEnrolExistingAsync(string challengeId, byte[] signature,
            string recoveryPassword, CancellationToken cancellationToken = default)
        {
            ExistingEnrolments++;
            RecoveryPassword = recoveryPassword;
            if (!_existingEnrolmentCommitted)
            {
                _existingEnrolmentCommitted = true;
                PhysicalExistingEnrolments++;
                AfterFirstExistingEnrolmentCommit?.Invoke();
            }
            else
            {
                ExistingEnrolmentProofs++;
                Status = Status with { State = VaultState.Locked, Drive = null };
            }
            if (DisconnectAfterExistingEnrolmentOnce)
            {
                DisconnectAfterExistingEnrolmentOnce = false;
                return Task.FromException<VaultStatus>(new BrokerClientException(
                    BrokerErrorCodes.OperationFailed,
                    "The enrolment response was lost after commit."));
            }
            return GetStatusAsync(cancellationToken);
        }
        public Task<BrokerChallenge> BeginUnlockAsync(CancellationToken cancellationToken = default) =>
            Task.FromResult(Challenge(BrokerOperation.UnlockVault));
        public Task<VaultStatus> CompleteUnlockAsync(string challengeId, byte[] signature,
            CancellationToken cancellationToken = default) => GetStatusAsync(cancellationToken);
        public Task<VaultStatus> UnlockWithRecoveryAsync(string recoveryPassword,
            CancellationToken cancellationToken = default)
        {
            RecoveryUnlocks++;
            RecoveryPassword = recoveryPassword;
            if (RecoveryFailure is not null) return Task.FromException<VaultStatus>(RecoveryFailure);
            Status = new VaultStatus(VaultState.Unlocked, "V:", null);
            if (DisconnectAfterRecoveryUnlockOnce)
            {
                DisconnectAfterRecoveryUnlockOnce = false;
                return Task.FromException<VaultStatus>(new BrokerClientException(
                    BrokerErrorCodes.OperationFailed,
                    "The recovery unlock completed, but its response was lost."));
            }
            return GetStatusAsync(cancellationToken);
        }
        public Task<BrokerChallenge> BeginReenrolAsync(CancellationToken cancellationToken = default) =>
            Task.FromResult(Challenge(BrokerOperation.ReenrolWindowsHello));
        public Task<VaultStatus> CompleteRecoveryReenrolAsync(string challengeId, byte[] signature,
            byte[] newHelloPublicKey, string recoveryPassword, CancellationToken cancellationToken = default)
        {
            RecoveryReenrolments++;
            if (ReenrolFailure is not null) return Task.FromException<VaultStatus>(ReenrolFailure);
            return GetStatusAsync(cancellationToken);
        }
        public Task<BrokerChallenge> BeginPendingRecoveryRepairAsync(
            CancellationToken cancellationToken = default) =>
            Task.FromResult(Challenge(BrokerOperation.RepairPendingRecovery));
        public Task<VaultStatus> CompletePendingRecoveryRepairAsync(string challengeId,
            byte[] signature, byte[] newHelloPublicKey, string recoveryPassword,
            string recoveryDeliveryId, CancellationToken cancellationToken = default)
        {
            PendingRecoveryRepairs++;
            LastRecoveryRepairDeliveryId = recoveryDeliveryId;
            if (ReenrolFailure is not null)
                return Task.FromException<VaultStatus>(ReenrolFailure);
            _pendingCreate = new CreateVaultResult(null, recoveryDeliveryId,
                RecoveryAcknowledged: true);
            if (DisconnectAfterPendingRecoveryRepairOnce)
            {
                DisconnectAfterPendingRecoveryRepairOnce = false;
                return Task.FromException<VaultStatus>(new BrokerClientException(
                    BrokerErrorCodes.OperationFailed,
                    "The broker committed the repair, but its response was lost."));
            }
            return GetStatusAsync(cancellationToken);
        }
        public async Task<VaultStatus> LockAsync(CancellationToken cancellationToken = default)
        {
            BrokerLocks++;
            LockEntered?.TrySetResult(true);
            if (LockGate is not null)
                await LockGate.Task.WaitAsync(cancellationToken);
            if (LockFailure is not null) throw LockFailure;
            Status = new VaultStatus(VaultState.Locked, null, null);
            return await GetStatusAsync(cancellationToken);
        }
        public Task HeartbeatAsync(CancellationToken cancellationToken = default)
        {
            Heartbeats++;
            return Task.CompletedTask;
        }
    }

    private static readonly List<string> Log = new();
    private static int _pass, _fail;
    private static string _dir = "";
    private static bool _exportOnly;
    private static bool _recoveryOnly;
    private static bool _deliveryOnly;
    private static bool _securityOnly;
    private static bool _missingParentOnly;
    private static bool _enrolRetryOnly;
    private static bool _autoLockOnly;

    private static void Check(string name, bool ok, string why, string? detail = null)
    {
        if (ok) { _pass++; Log.Add($"PASS  {name}" + (detail is null ? "" : $"\n        {detail}")); }
        else { _fail++; Log.Add($"FAIL  {name}\n        {why}"); }
    }

    [STAThread]
    public static void Main(string[] args)
    {
        // The gate may run elevated; window behaviour must not vary with it.
        VaultDrop.Security.ElevationGuard.Probe = () => false;
        _dir = args.Length > 0 ? args[0] : @"C:\tmp\VaultDropUiTests";
        _exportOnly = args.Contains("--export-only", StringComparer.OrdinalIgnoreCase);
        _recoveryOnly = args.Contains("--recovery-only", StringComparer.OrdinalIgnoreCase);
        _deliveryOnly = args.Contains("--delivery-only", StringComparer.OrdinalIgnoreCase);
        _securityOnly = args.Contains("--security-only", StringComparer.OrdinalIgnoreCase);
        _missingParentOnly = args.Contains("--missing-parent-only", StringComparer.OrdinalIgnoreCase);
        _enrolRetryOnly = args.Contains("--enrol-retry-only", StringComparer.OrdinalIgnoreCase);
        _autoLockOnly = args.Contains("--auto-lock-only", StringComparer.OrdinalIgnoreCase);
        Directory.CreateDirectory(_dir);
        AppDomain.CurrentDomain.UnhandledException += (_, e) =>
            File.WriteAllText(Path.Combine(_dir, "crash.txt"), e.ExceptionObject?.ToString());

        try { Run(); }
        catch (Exception ex) { File.WriteAllText(Path.Combine(_dir, "crash.txt"), ex.ToString()); }
    }

    private static void Run()
    {
        var app = new Application { ShutdownMode = ShutdownMode.OnExplicitShutdown };
        app.Resources.MergedDictionaries.Add(new ResourceDictionary
        { Source = new Uri("pack://application:,,,/VaultDrop;component/Theme/Tokens.xaml") });

        app.Startup += async (_, _) =>
        {
            try { await RunAllAsync(); }
            catch (Exception ex) { Check("harness", false, ex.ToString()); }
            finally
            {
                Log.Add(_fail == 0 ? $"\nRESULT: ALL PASS ({_pass} cases)" : $"\nRESULT: FAILED ({_fail} of {_pass + _fail})");
                File.WriteAllLines(Path.Combine(_dir, "ui-tests.log"), Log);
                app.Shutdown();
            }
        };
        app.Run();
    }

    private static Task Settle(int ms = 250) =>
        Application.Current.Dispatcher.InvokeAsync(async () => await Task.Delay(ms),
            DispatcherPriority.ApplicationIdle).Task.Unwrap();

    private static (ConfigStore store, VaultConfig config, ScriptedRunner runner, VaultEngine engine) NewEnv(string name)
    {
        var dir = Path.Combine(_dir, name);
        Directory.CreateDirectory(dir);
        var vhd = Path.Combine(dir, "vault.vhdx");
        File.WriteAllText(vhd, "stand-in for a real vault file");
        var store = new ConfigStore(dir);
        var config = new VaultConfig { VhdPath = vhd, AutoLockMinutes = 5 };
        store.Save(config);
        var runner = new ScriptedRunner();
        return (store, config, runner, new VaultEngine(runner));
    }

    private const string UnlockedJson = "{\"state\":\"Unlocked\",\"drive\":\"V:\",\"freeBytes\":1048576}";

    private static string UnlockedAt(string dir) =>
        "{\"state\":\"Unlocked\",\"drive\":\"" + dir.Replace("\\", "\\\\") + "\",\"freeBytes\":10485760}";

    private static bool IsLockCall(string script) =>
        script.Contains("Lock-BitLocker") || script.Contains("Dismount-DiskImage");

    private static async Task RunAllAsync()
    {
        using var boxes = new MessageBoxWatcher();

        if (_autoLockOnly)
        {
            await Case09_AutoLockFires();
            await Case52_BrokerAutoLockAndRecoveryActionsFollowState();
            await Case53_BrokerAutoLockContinuesInTray();
            await Case54_FailedAutoLockDoesNotRenewBrokerLease();
            return;
        }

        if (_enrolRetryOnly)
        {
            await Case14_ExistingVaultAddsThisPc();
            await Case29_LostExistingEnrolmentResponseRetriesWithoutAddingAProtector();
            await Case30_PostBrokerConfigLossRestartsWithoutAddingAProtector();
            return;
        }

        if (_missingParentOnly)
        {
            await Case27_MissingVaultParentIsCreatedBeforePrivilegedSetup();
            return;
        }

        if (_securityOnly)
        {
            await Case26_HostProtectionWarningsAreHonestAndStateful();
            return;
        }

        if (_deliveryOnly)
        {
            await Case23_NullCreateResponseRetriesBrokerDelivery();
            await Case24_DisconnectResumesDeliveryAfterWizardRestart();
            await Case25_AcknowledgementFollowsExportAndRetriesWithoutRecreating();
            await Case31_LostHelloBeforeAcknowledgementRepairsAfterRestart();
            await Case32_LostRepairResponseRetriesAfterRestart();
            await Case33_AcknowledgedVaultRequiresExistingRecoveryProof();
            await Case34_CloseWaitsForRecoveryProofLockVerification();
            await Case35_LostRecoveryProofResponseStillLocksBeforeRetry();
            await Case36_NewRecoveryDialogAcceptsUnusedDestination();
            return;
        }

        if (_exportOnly)
        {
            await Case01_WizardEndToEnd();
            await Case20_ExistingRecoveryDestinationBlocksCreation();
            await Case21_UnsavedRecoveryRemainsVisibleAndRetryDoesNotRecreate();
            await Case22_CloseCannotAbandonCreationWithAReservedKeyFile();
            await Case23_NullCreateResponseRetriesBrokerDelivery();
            await Case24_DisconnectResumesDeliveryAfterWizardRestart();
            await Case25_AcknowledgementFollowsExportAndRetriesWithoutRecreating();
            await Case33_AcknowledgedVaultRequiresExistingRecoveryProof();
            await Case34_CloseWaitsForRecoveryProofLockVerification();
            await Case35_LostRecoveryProofResponseStillLocksBeforeRetry();
            await Case36_NewRecoveryDialogAcceptsUnusedDestination();
            await Case37_ControlledFolderAccessPointsToSafeRetry();
            await Case38_SetupLaunchUsesTrustedWindowsPowerShell();
            await Case39_SetupLaunchFailureReportsNativeCode();
            await Case40_ElevatedLauncherReverifiesPinnedSetup();
            return;
        }

        if (_recoveryOnly)
        {
            await Case15_InvalidRecoveryNeverReplacesHello();
            await Case16_BrokerFailureRetainsOriginalHello();
            await Case50_RecoveryClosesBeforeHelloPrompt();
            await Case51_FailedRecoveryLockPreventsHelloReplacement();
            await Case17_RestartFallsBackWhenPendingKeyIsMissing();
            await Case18_SlotMarkerIsAtomicAndContainsNoKeyMaterial();
            await Case19_PostCommitMarkerFailureRecoversOnRestart();
            await Case31_LostHelloBeforeAcknowledgementRepairsAfterRestart();
            await Case32_LostRepairResponseRetriesAfterRestart();
            return;
        }

        await Case01_WizardEndToEnd();
        await Case02_NextBlockedUntilKeySaved();
        await Case03_KeyBesideVaultWarns();
        await Case04_CloudPathWarns();
        await Case05_WrongThenRightPassword();
        await Case06_FolderStructurePreserved();
        await Case07_MoveModeWithLockedFile();
        await Case08_TooBigForVault(boxes);
        await Case09_AutoLockFires();
        await Case10_CloseMinimisesToTray();
        await Case11_ExitLocksFirst();
        await Case12_StartupOffersToLock(boxes);
        await Case13_SessionEndingLocks();
        await Case14_ExistingVaultAddsThisPc();
        await Case15_InvalidRecoveryNeverReplacesHello();
        await Case16_BrokerFailureRetainsOriginalHello();
        await Case17_RestartFallsBackWhenPendingKeyIsMissing();
        await Case18_SlotMarkerIsAtomicAndContainsNoKeyMaterial();
        await Case19_PostCommitMarkerFailureRecoversOnRestart();
        await Case20_ExistingRecoveryDestinationBlocksCreation();
        await Case21_UnsavedRecoveryRemainsVisibleAndRetryDoesNotRecreate();
        await Case22_CloseCannotAbandonCreationWithAReservedKeyFile();
        await Case23_NullCreateResponseRetriesBrokerDelivery();
        await Case24_DisconnectResumesDeliveryAfterWizardRestart();
        await Case25_AcknowledgementFollowsExportAndRetriesWithoutRecreating();
        await Case26_HostProtectionWarningsAreHonestAndStateful();
        await Case27_MissingVaultParentIsCreatedBeforePrivilegedSetup();
        await Case28_ExitRefusesToQuitWhenLockCannotBeVerified(boxes);
        await Case29_LostExistingEnrolmentResponseRetriesWithoutAddingAProtector();
        await Case30_PostBrokerConfigLossRestartsWithoutAddingAProtector();
        await Case31_LostHelloBeforeAcknowledgementRepairsAfterRestart();
        await Case32_LostRepairResponseRetriesAfterRestart();
        await Case33_AcknowledgedVaultRequiresExistingRecoveryProof();
        await Case34_CloseWaitsForRecoveryProofLockVerification();
        await Case35_LostRecoveryProofResponseStillLocksBeforeRetry();
        await Case36_NewRecoveryDialogAcceptsUnusedDestination();
        await Case37_ControlledFolderAccessPointsToSafeRetry();
        await Case38_SetupLaunchUsesTrustedWindowsPowerShell();
        await Case39_SetupLaunchFailureReportsNativeCode();
        await Case40_ElevatedLauncherReverifiesPinnedSetup();
        await Case41_ContentsListShowsDropsAndClearsOnLock();
        await Case42_BannerMenuOpensAndGatesWhileBusy();
        await Case43_LockButtonFollowsVaultState();
        await Case44_NoVaultMapsToCheckAgain();
        Case45_ElevationGuardMarkerLogic();
        await Case46_HostWarningSnoozeHidesAndSelfCancels();
        Case47_StoppedBrokerServiceIsStartedNotReinstalled();
        await Case48_HelloPreflightBlocksAndIgnoresStaleChecks();
        await Case49_FailedSettingsSaveKeepsCurrentValues(boxes);
        await Case50_RecoveryClosesBeforeHelloPrompt();
        await Case51_FailedRecoveryLockPreventsHelloReplacement();
        await Case52_BrokerAutoLockAndRecoveryActionsFollowState();
        await Case53_BrokerAutoLockContinuesInTray();
        await Case54_FailedAutoLockDoesNotRenewBrokerLease();
    }

    private static async Task Case52_BrokerAutoLockAndRecoveryActionsFollowState()
    {
        const string name = "52 broker auto-lock keeps the idle deadline across status refreshes";
        var (store, config, _, _) = NewEnv("case52");
        config.AutoLockMinutes = 1;
        config.PendingRecoveryDeliveryId = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa";
        var broker = new FakeBroker();
        var main = new MainWindow(store, config, broker, new FakeHello())
        { Left = -3000, Top = -3000 };
        main.Show(); await Settle();

        broker.Status = new VaultStatus(VaultState.Unlocked, "V:", 1_048_576, config.VhdPath);
        await main.RefreshStatusAsync();
        var countdown = GetPrivate<Core.Locking.LockCountdown>(main, "_countdown");
        await main.RefreshStatusAsync();
        var sameCountdown = ReferenceEquals(countdown,
            GetPrivate<Core.Locking.LockCountdown>(main, "_countdown"));
        var unlockedActions = Get<Button>(main, "RecoveryButton").Visibility == Visibility.Collapsed
            && Get<System.Windows.Controls.MenuItem>(main, "MenuRecoveryItem").Visibility == Visibility.Collapsed
            && Get<Button>(main, "PendingRecoveryRepairButton").IsEnabled
            && Get<TextBlock>(main, "CountdownText").Visibility == Visibility.Visible
            && Get<TextBlock>(main, "CountdownText").Text.StartsWith("Auto-lock in ")
            && Get<TextBlock>(main, "CountdownText").ToolTip.ToString()!.Contains("1 min idle");
        await InvokeAsync(main, "AutoLockTickAsync");
        var activeHeartbeat = broker.Heartbeats == 1 && broker.BrokerLocks == 0;

        SetPrivate(main, "_countdown",
            new Core.Locking.LockCountdown(TimeSpan.FromMinutes(1), DateTime.UtcNow.AddMinutes(-5)));
        await main.RefreshStatusAsync();
        await InvokeAsync(main, "AutoLockTickAsync");
        var lockedActions = broker.BrokerLocks == 1 && broker.Heartbeats == 1
            && broker.Status.State == VaultState.Locked
            && Get<Button>(main, "RecoveryButton").Visibility == Visibility.Visible
            && Get<TextBlock>(main, "CountdownText").Visibility == Visibility.Collapsed
            && Get<Button>(main, "RecoveryButton").IsEnabled;

        Check(name, sameCountdown && unlockedActions && activeHeartbeat && lockedActions,
            $"countdownPreserved={sameCountdown} unlockedActions={unlockedActions} " +
            $"activeHeartbeat={activeHeartbeat} lockedActions={lockedActions} " +
            $"locks={broker.BrokerLocks} heartbeats={broker.Heartbeats}",
            "refresh does not restart inactivity; overdue lock runs before a heartbeat");
        Teardown(main);
        main.Close(); await Settle();
    }

    private static async Task Case53_BrokerAutoLockContinuesInTray()
    {
        const string name = "53 broker auto-lock runs while the window is in the tray";
        var (store, config, _, _) = NewEnv("case53");
        config.AutoLockMinutes = 1;
        config.MinimiseToTray = true;
        var broker = new FakeBroker();
        var main = new MainWindow(store, config, broker, new FakeHello())
        { Left = -3000, Top = -3000 };
        main.Show(); await Settle();
        broker.Status = new VaultStatus(VaultState.Unlocked, "V:", 1_048_576, config.VhdPath);
        await main.RefreshStatusAsync();
        main.Close();
        var hidden = !main.IsVisible && GetPrivate<System.Windows.Threading.DispatcherTimer>(main,
            "_timer").IsEnabled;
        SetPrivate(main, "_countdown",
            new Core.Locking.LockCountdown(TimeSpan.FromMinutes(1), DateTime.UtcNow.AddMinutes(-5)));
        await Settle(11_000); // exercise the actual DispatcherTimer after Hide()

        Check(name, hidden && broker.BrokerLocks == 1 && broker.Heartbeats == 0
            && broker.Status.State == VaultState.Locked,
            $"hidden={hidden} locks={broker.BrokerLocks} heartbeats={broker.Heartbeats} " +
            $"state={broker.Status.State}",
            "hiding the window leaves the idle timer armed and an overdue vault is locked");
        Teardown(main);
        main.Close(); await Settle();
    }

    private static async Task Case54_FailedAutoLockDoesNotRenewBrokerLease()
    {
        const string name = "54 failed auto-lock does not renew the broker lease";
        var (store, config, _, _) = NewEnv("case54");
        var broker = new FakeBroker
        {
            LockFailure = new BrokerClientException(BrokerErrorCodes.OperationFailed,
                "Injected auto-lock failure."),
        };
        var main = new MainWindow(store, config, broker, new FakeHello())
        { Left = -3000, Top = -3000 };
        main.Show(); await Settle();
        broker.Status = new VaultStatus(VaultState.Unlocked, "V:", 1_048_576, config.VhdPath);
        await main.RefreshStatusAsync();
        SetPrivate(main, "_countdown",
            new Core.Locking.LockCountdown(TimeSpan.FromMinutes(1), DateTime.UtcNow.AddMinutes(-5)));
        await InvokeAsync(main, "AutoLockTickAsync");
        GetPrivate<Core.Locking.LockCountdown>(main, "_countdown").Poke(DateTime.UtcNow);
        await main.RefreshStatusAsync();
        await InvokeAsync(main, "AutoLockTickAsync");

        Check(name, broker.BrokerLocks == 2 && broker.Heartbeats == 0
            && broker.Status.State == VaultState.Unlocked,
            $"locks={broker.BrokerLocks} heartbeats={broker.Heartbeats} state={broker.Status.State}",
            "the service watchdog can still expire its lease if a local auto-lock fails");
        Teardown(main);
        main.Close(); await Settle();
    }

    private static async Task Case50_RecoveryClosesBeforeHelloPrompt()
    {
        const string name = "50 recovery closes vault before Windows Hello prompt";
        var broker = new FakeBroker();
        var closedBeforePrompt = false;
        var hello = new FakeHello
        {
            BeforePrepareReplacement = () => closedBeforePrompt =
                broker.RecoveryUnlocks == 1 && broker.BrokerLocks == 1
                && broker.Status.State == VaultState.Locked,
        };

        _ = await new RecoveryReenrolmentWorkflow(broker, hello).RunAsync(
            new Window(), "111111-222222-333333-444444-555555-666666-777777-888888");

        Check(name, closedBeforePrompt && broker.RecoveryReenrolments == 1
            && hello.ActiveCredential == "replacement",
            $"closedBeforePrompt={closedBeforePrompt} locks={broker.BrokerLocks} " +
            $"commits={broker.RecoveryReenrolments} active={hello.ActiveCredential}",
            "the recovery proof is followed by a verified lock before PIN preparation");
    }

    private static async Task Case51_FailedRecoveryLockPreventsHelloReplacement()
    {
        const string name = "51 failed pre-PIN lock leaves Windows Hello unchanged";
        var broker = new FakeBroker
        {
            LockFailure = new BrokerClientException(BrokerErrorCodes.OperationFailed,
                "Injected lock verification failure."),
        };
        var hello = new FakeHello();
        var failed = false;
        try
        {
            _ = await new RecoveryReenrolmentWorkflow(broker, hello).RunAsync(
                new Window(), "111111-222222-333333-444444-555555-666666-777777-888888");
        }
        catch (BrokerClientException) { failed = true; }

        Check(name, failed && broker.RecoveryUnlocks == 1 && broker.BrokerLocks >= 1
            && broker.RecoveryReenrolments == 0 && hello.ReplaceCalls == 0
            && hello.ActiveCredential == "original",
            $"failed={failed} unlocks={broker.RecoveryUnlocks} locks={broker.BrokerLocks} " +
            $"commits={broker.RecoveryReenrolments} replacements={hello.ReplaceCalls}",
            "an unverified close stops before creating a replacement Hello credential");
    }

    private static async Task Case48_HelloPreflightBlocksAndIgnoresStaleChecks()
    {
        const string name = "48 Windows Hello preflight blocks Next and ignores stale checks";
        var (store, _, _, _) = NewEnv("case48");
        var checks = new[]
        {
            new TaskCompletionSource<bool>(TaskCreationOptions.RunContinuationsAsynchronously),
            new TaskCompletionSource<bool>(TaskCreationOptions.RunContinuationsAsynchronously),
            new TaskCompletionSource<bool>(TaskCreationOptions.RunContinuationsAsynchronously),
        };
        var nextCheck = 0;
        WizardWindow.HelloAvailabilityProbe = () => checks[nextCheck++].Task;
        var window = new WizardWindow(store, new VaultConfig(), new FakeBroker(),
            new FakeHello(), new FakeInstaller()) { Left = -3000, Top = -3000 };
        try
        {
            window.Show();
            await Settle();
            Set(window, "PathBox", Path.Combine(_dir, "case48", "new-vault.vhdx"));
            Click(window, "NextButton");
            var initiallyBlocked = !Get<Button>(window, "NextButton").IsEnabled;
            Click(window, "NextButton"); // direct routed event must not bypass the pending check
            var stayedOnStepTwo = Get<TextBlock>(window, "StepLabel").Text.Contains("2 of 4");

            checks[0].SetResult(false);
            await Settle();
            var failureBlocked = !Get<Button>(window, "NextButton").IsEnabled
                && Get<TextBlock>(window, "HelloPreflightText").Text.Contains("No Windows Hello PIN");

            Click(window, "HelloPreflightRetry"); // check 2 remains pending
            Click(window, "BackButton");
            Click(window, "NextButton"); // check 3 starts on the revisited step
            checks[2].SetResult(true);
            await Settle();
            checks[1].SetResult(false); // late result from the previous visit
            await Settle();
            var latestResultWon = Get<Button>(window, "NextButton").IsEnabled
                && Get<TextBlock>(window, "HelloPreflightText").Visibility == Visibility.Collapsed;
            Click(window, "NextButton");
            var advanced = Get<TextBlock>(window, "StepLabel").Text.Contains("3 of 4");

            Check(name, initiallyBlocked && stayedOnStepTwo && failureBlocked
                && latestResultWon && advanced && nextCheck == 3,
                $"initiallyBlocked={initiallyBlocked} stayedOnStepTwo={stayedOnStepTwo} " +
                $"failureBlocked={failureBlocked} latestResultWon={latestResultWon} " +
                $"advanced={advanced} probes={nextCheck}",
                "Next waits for a successful current check, including after Back and retry");
        }
        finally
        {
            WizardWindow.HelloAvailabilityProbe = null;
            window.Close();
            await Settle();
        }
    }

    private static async Task Case49_FailedSettingsSaveKeepsCurrentValues(MessageBoxWatcher boxes)
    {
        const string name = "49 failed settings save leaves active values unchanged";
        var dir = Path.Combine(_dir, "case49");
        Directory.CreateDirectory(dir);
        Directory.CreateDirectory(Path.Combine(dir, "config.json"));
        var store = new ConfigStore(dir);
        var config = new VaultConfig
        {
            VhdPath = Path.Combine(dir, "vault.vhdx"),
            AutoLockMinutes = 5,
            MoveInsteadOfCopy = false,
            MinimiseToTray = true,
        };
        var window = new SettingsWindow(store, config) { Left = -3000, Top = -3000 };
        var messagesBefore = boxes.Seen.Count;
        try
        {
            window.Show();
            Get<Slider>(window, "AutoLockSlider").Value = 20;
            Get<CheckBox>(window, "MoveDefault").IsChecked = true;
            Get<CheckBox>(window, "TrayToggle").IsChecked = false;
            Invoke(window, "OnSave", window, new RoutedEventArgs());
            await Settle();
            var unchanged = config.AutoLockMinutes == 5 && !config.MoveInsteadOfCopy
                && config.MinimiseToTray;
            var errorShown = boxes.Seen.Skip(messagesBefore)
                .Any(message => message.Contains("Settings could not be saved"));
            Check(name, unchanged && errorShown && window.IsLoaded,
                $"unchanged={unchanged} errorShown={errorShown} open={window.IsLoaded}",
                "a save failure is explained and the active settings remain as they were");
        }
        finally
        {
            window.Close();
            Directory.Delete(Path.Combine(dir, "config.json"));
            await Settle();
        }
    }

    private static void Case47_StoppedBrokerServiceIsStartedNotReinstalled()
    {
        const string name = "47 a stopped broker service is started, never answered with setup";
        var original = VaultDrop.Security.BrokerServiceControl.ElevatedStart;
        try
        {
            var requested = new List<string>();
            VaultDrop.Security.BrokerServiceControl.ElevatedStart = svc => { requested.Add(svc); return true; };
            var started = VaultDrop.Security.BrokerServiceControl.TryStart();
            var askedForTheRightService = requested.Count == 1
                && requested[0] == VaultDrop.Core.Broker.BrokerEndpoint.ServiceName;

            // A refused elevation, a missing service, or any Win32 failure must
            // report false so the caller falls back rather than assuming the
            // broker is now reachable.
            VaultDrop.Security.BrokerServiceControl.ElevatedStart = _ => false;
            var declineReportsFailure = !VaultDrop.Security.BrokerServiceControl.TryStart();

            VaultDrop.Security.BrokerServiceControl.ElevatedStart =
                _ => throw new System.ComponentModel.Win32Exception(1223); // user cancelled UAC
            var cancelledUacIsHandled = !VaultDrop.Security.BrokerServiceControl.TryStart();

            Check(name, started && askedForTheRightService && declineReportsFailure && cancelledUacIsHandled,
                $"started={started} rightService={askedForTheRightService} " +
                $"decline={declineReportsFailure} cancelledUac={cancelledUacIsHandled}",
                "the service start is attempted by name, and every refusal falls back instead of throwing");
        }
        finally { VaultDrop.Security.BrokerServiceControl.ElevatedStart = original; }
    }

    private static async Task Case46_HostWarningSnoozeHidesAndSelfCancels()
    {
        const string name = "46 host-warning snooze hides, persists, and voids on posture change";
        var dir = Path.Combine(_dir, "case46");
        Directory.CreateDirectory(dir);
        var store = new ConfigStore(dir);
        var config = new VaultConfig { VhdPath = Path.Combine(dir, "v.vhdx"), AutoLockMinutes = 5 };
        File.WriteAllText(config.VhdPath, "stub");
        store.Save(config);
        var broker = new FakeBroker();
        broker.Status = broker.Status with
        {
            MachineSecretProtection = MachineSecretProtectionProvider.Tpm,
            WindowsVolumeEncryption = WindowsVolumeEncryptionState.Unprotected,
        };

        var main = new MainWindow(store, config, broker, new FakeHello()) { Left = -3000, Top = -3000 };
        main.Show(); await Settle();
        await main.RefreshStatusAsync(); await Settle(200);

        var warning = Get<TextBlock>(main, "SecurityWarning");
        var snoozeButton = Get<Button>(main, "SnoozeWarningsButton");
        var note = Get<TextBlock>(main, "SnoozedNote");
        Click(main, "ProtectionButton");
        await Settle();
        var warnsBefore = warning.IsVisible
            && warning.Text.Contains("not encrypted")
            && snoozeButton.Visibility == Visibility.Visible;

        Click(main, "SnoozeWarningsButton");
        await Settle(200);
        var hiddenAfterSnooze = warning.Visibility == Visibility.Collapsed
            && note.Visibility == Visibility.Visible
            && store.Load().HostWarningsSnoozedUntilUtc is not null;

        // Posture change (drive becomes protected, then unprotected again with
        // a DIFFERENT warning set via software key) must void the snooze.
        broker.Status = broker.Status with
        {
            MachineSecretProtection = MachineSecretProtectionProvider.Software,
        };
        await main.RefreshStatusAsync(); await Settle(200);
        var revealedOnChange = warning.Visibility == Visibility.Visible
            && warning.Text.Contains("software key storage")
            && store.Load().HostWarningsSnoozedUntilUtc is null;

        Check(name, warnsBefore && hiddenAfterSnooze && revealedOnChange,
            $"before={warnsBefore} hidden={hiddenAfterSnooze} revealed={revealedOnChange}",
            "snooze hides the accepted warnings, survives via config, and cancels itself when the posture shifts");
        Teardown(main);
        main.Close(); await Settle();
    }

    // ---- 41-45: first-field-use fixes ------------------------------------

    private static async Task Case41_ContentsListShowsDropsAndClearsOnLock()
    {
        const string name = "41 contents list shows drops and clears on lock";
        var (store, config, runner, engine) = NewEnv("case41");
        var src1 = Path.Combine(_dir, "case41", "codes.txt");
        var src2 = Path.Combine(_dir, "case41", "scan.bin");
        File.WriteAllText(src1, "2fa");
        File.WriteAllBytes(src2, new byte[2048]);
        var vault = Path.Combine(_dir, "case41", "vault-contents");
        Directory.CreateDirectory(vault);
        runner.Status = UnlockedAt(vault);

        var main = new MainWindow(store, config, engine) { Left = -3000, Top = -3000 };
        main.Show(); await Settle();
        await main.HandleDropAsync(new[] { src1, src2 });
        await Settle(600);

        var panel = Get<System.Windows.Controls.Border>(main, "ContentsPanel");
        var list = Get<System.Windows.Controls.ListView>(main, "ContentsList");
        var count = Get<TextBlock>(main, "ContentsCount");
        var listedAfterDrop = panel.Visibility == Visibility.Visible && list.Items.Count == 2
            && count.Text == "2 items";

        runner.Status = "{\"state\":\"Locked\"}";
        await main.LockNowAsync();
        await Settle(400);
        var clearedOnLock = panel.Visibility == Visibility.Collapsed && list.Items.Count == 0;

        Check(name, listedAfterDrop && clearedOnLock,
            $"afterDrop: vis={panel.Visibility} items={list.Items.Count} count='{count.Text}'; " +
            $"afterLock: vis={panel.Visibility} items={list.Items.Count}",
            "both dropped files listed with a count, and no names linger after locking");
        Teardown(main);
        main.Close(); await Settle();
    }

    private static async Task Case42_BannerMenuOpensAndGatesWhileBusy()
    {
        const string name = "42 banner menu opens and gates while busy";
        var (store, config, runner, engine) = NewEnv("case42");
        var vault = Path.Combine(_dir, "case42", "vault-contents");
        Directory.CreateDirectory(vault);
        runner.Status = UnlockedAt(vault);

        var main = new MainWindow(store, config, engine) { Left = -3000, Top = -3000 };
        main.Show(); await Settle();
        await main.RefreshStatusAsync();
        await Settle(300);

        Click(main, "MenuButton");
        await Settle(200);
        var menu = Get<System.Windows.Controls.ContextMenu>(main, "MainMenu");
        var opened = menu.IsOpen;
        var idleEnabled = Get<System.Windows.Controls.MenuItem>(main, "MenuLockItem").IsEnabled
            && Get<System.Windows.Controls.MenuItem>(main, "MenuOpenItem").IsEnabled
            && Get<System.Windows.Controls.MenuItem>(main, "MenuSettingsItem").IsEnabled;
        menu.IsOpen = false;
        await Settle(150);

        Invoke(main, "SetBusy", true);
        var busyGated = !Get<System.Windows.Controls.MenuItem>(main, "MenuLockItem").IsEnabled
            && !Get<System.Windows.Controls.MenuItem>(main, "MenuOpenItem").IsEnabled
            && !Get<System.Windows.Controls.MenuItem>(main, "MenuRecoveryItem").IsEnabled
            && !Get<Button>(main, "DropButton").IsEnabled
            && !Get<Button>(main, "AddFilesButton").IsEnabled
            && !Get<Button>(main, "SettingsButton").IsEnabled
            && !Get<Button>(main, "LockButton").IsEnabled;
        Invoke(main, "SetBusy", false);
        var releasedAfterBusy = Get<System.Windows.Controls.MenuItem>(main, "MenuLockItem").IsEnabled;

        Check(name, opened && idleEnabled && busyGated && releasedAfterBusy,
            $"opened={opened} idleEnabled={idleEnabled} busyGated={busyGated} released={releasedAfterBusy}",
            "menu opens from its button, and every risky item disables while an operation runs");
        Teardown(main);
        main.Close(); await Settle();
    }

    private static async Task Case43_LockButtonFollowsVaultState()
    {
        const string name = "43 lock button follows the vault state";
        var (store, config, runner, engine) = NewEnv("case43");
        var main = new MainWindow(store, config, engine) { Left = -3000, Top = -3000 };
        main.Show(); await Settle();

        runner.Status = "{\"state\":\"Locked\"}";
        await main.RefreshStatusAsync(); await Settle(150);
        var lockButton = Get<Button>(main, "LockButton");
        var openButton = Get<Button>(main, "OpenButton");
        var locked = Get<Button>(main, "DropButton").IsVisible && Get<Button>(main, "DropButton").IsEnabled
            && !lockButton.IsVisible && !lockButton.IsEnabled && (string)lockButton.Content == "Locked"
            && (string)openButton.Content == "Unlock vault";

        runner.Status = UnlockedJson;
        await main.RefreshStatusAsync(); await Settle(150);
        var unlocked = !Get<Button>(main, "DropButton").IsVisible && Get<Button>(main, "AddFilesButton").IsEnabled
            && lockButton.IsVisible && lockButton.IsEnabled && (string)lockButton.Content == "Lock Now"
            && (string)openButton.Content == "Open in Explorer";

        runner.Status = "{\"state\":\"MountedLocked\",\"drive\":\"V:\"}";
        await main.RefreshStatusAsync(); await Settle(150);
        var mounted = lockButton.IsEnabled && (string)lockButton.Content == "Detach"
            && (string)openButton.Content == "Unlock vault";

        Check(name, locked && unlocked && mounted,
            $"locked=({lockButton.IsEnabled},{lockButton.Content}) states: locked={locked} unlocked={unlocked} mounted={mounted}",
            "Locked disables it, Unlocked reads Lock Now, MountedLocked reads Detach");
        Teardown(main);
        main.Close(); await Settle();
    }

    private static async Task Case44_NoVaultMapsToCheckAgain()
    {
        const string name = "44 missing vault maps to Check again, not a dead end";
        var (store, config, runner, engine) = NewEnv("case44");
        File.Delete(config.VhdPath!); // the engine reports NoVault on a missing file

        var main = new MainWindow(store, config, engine) { Left = -3000, Top = -3000 };
        main.Show(); await Settle();
        await main.RefreshStatusAsync(); await Settle(150);

        var openButton = Get<Button>(main, "OpenButton");
        var ok = openButton.IsEnabled && (string)openButton.Content == "Check again"
            && !Get<Button>(main, "LockButton").IsEnabled
            && !Get<Button>(main, "RecoveryButton").IsEnabled
            && !Get<System.Windows.Controls.MenuItem>(main, "MenuOpenItem").IsEnabled
            && !Get<Button>(main, "DropButton").IsEnabled
            && Get<TextBlock>(main, "DropHint").Text.Contains("missing");

        Check(name, ok,
            $"open=({openButton.IsEnabled},{openButton.Content}) lock={Get<Button>(main, "LockButton").IsEnabled} " +
            $"recovery={Get<Button>(main, "RecoveryButton").IsEnabled} hint='{Get<TextBlock>(main, "DropHint").Text}'",
            "a reconnect is one click away while every path that needs the file is disabled");
        Teardown(main);
        main.Close(); await Settle();
    }

    private static void Case45_ElevationGuardMarkerLogic()
    {
        const string name = "45 elevation guard offers restart once, never loops";
        var original = VaultDrop.Security.ElevationGuard.Probe;
        try
        {
            VaultDrop.Security.ElevationGuard.Probe = () => true;
            var offersWhenElevated = VaultDrop.Security.ElevationGuard.ShouldOfferRestart(Array.Empty<string>());
            var silentWhenMarked = !VaultDrop.Security.ElevationGuard.ShouldOfferRestart(
                new[] { VaultDrop.Security.ElevationGuard.DeElevatedMarker });
            var caseInsensitive = !VaultDrop.Security.ElevationGuard.ShouldOfferRestart(
                new[] { "--DeElevated" });
            VaultDrop.Security.ElevationGuard.Probe = () => false;
            var silentWhenNormal = !VaultDrop.Security.ElevationGuard.ShouldOfferRestart(Array.Empty<string>());
            Check(name, offersWhenElevated && silentWhenMarked && caseInsensitive && silentWhenNormal,
                $"offers={offersWhenElevated} marked={silentWhenMarked} ci={caseInsensitive} normal={silentWhenNormal}",
                "elevated launches get one offer; the marked relaunch and normal launches get none");
        }
        finally { VaultDrop.Security.ElevationGuard.Probe = original; }
    }

    // ---- 1: wizard end to end -------------------------------------------

    private static async Task Case01_WizardEndToEnd()
    {
        const string name = "01 wizard end to end";
        var (store, _, runner, engine) = NewEnv("case01");
        var target = Path.Combine(_dir, "case01", $"created-{Guid.NewGuid():N}.vhdx");
        var keyPath = Path.Combine(_dir, "case01", $"recovery-key-{Guid.NewGuid():N}.txt");
        runner.Handler = (script, _) =>
        {
            if (script.Contains("create vdisk"))
            {
                // DiskPart creates the VHDX in production. The identity-pinned
                // cleanup lease now deliberately verifies that the file exists,
                // so the scripted runner must model that side effect too.
                File.WriteAllText(target, "stand-in for the newly created vault file");
                return new ProcessResult(0, "ok", "");
            }
            if (script.Contains("Initialize-Disk") || script.Contains("New-Partition"))
                return new ProcessResult(0, "{\"drive\":\"V:\"}", "");
            if (script.Contains("Enable-BitLocker"))
                return new ProcessResult(0,
                    "{\"recoveryPassword\":\"111111-222222-333333-444444-555555-666666-777777-888888\"}", "");
            return new ProcessResult(0, "{\"state\":\"Locked\"}", "");
        };

        var w = new WizardWindow(store, new VaultConfig(), engine) { Left = -3000, Top = -3000 };
        w.Show();
        await Settle();

        Set(w, "PathBox", target);
        Click(w, "NextButton"); await Settle();
        SetPw(w, "Pw1", "correct horse battery staple");
        SetPw(w, "Pw2", "correct horse battery staple");
        await Settle();
        Click(w, "NextButton"); await Settle();

        SetPrivate(w, "_keyPath", keyPath);
        Invoke(w, "UpdateKeyGate");
        await Settle();
        Click(w, "NextButton"); await Settle();
        Click(w, "NextButton");
        await Settle(1500);

        var saved = store.Load();
        var keyWritten = File.Exists(keyPath) && File.ReadAllText(keyPath).Contains("111111");
        Check(name, saved?.VhdPath == target && keyWritten,
            $"configured='{saved?.VhdPath}' expected='{target}' keyWritten={keyWritten} " +
            $"pathBox='{Get<TextBox>(w, "PathBox").Text}' progress='{Get<TextBlock>(w, "ProgressText").Text}'",
            "vault configured and the recovery key written to disk");
        w.Close();
        await Settle();
    }

    // ---- 2-4: wizard guards ---------------------------------------------

    private static async Task<WizardWindow> WizardAtKeyStep(string folder, string vaultPath)
    {
        var (store, _, _, engine) = NewEnv(folder);
        var w = new WizardWindow(store, new VaultConfig(), engine) { Left = -3000, Top = -3000 };
        w.Show();
        await Settle();
        Set(w, "PathBox", vaultPath);
        Click(w, "NextButton"); await Settle();
        SetPw(w, "Pw1", "correct horse battery staple");
        SetPw(w, "Pw2", "correct horse battery staple");
        await Settle();
        Click(w, "NextButton"); await Settle();
        return w;
    }

    private static async Task Case02_NextBlockedUntilKeySaved()
    {
        const string name = "02 next blocked until the recovery key is saved";
        var w = await WizardAtKeyStep("case02", Path.Combine(_dir, "case02", "v.vhdx"));
        var blocked = !Get<Button>(w, "NextButton").IsEnabled;
        Check(name, blocked, "Next was enabled before any recovery key was saved",
            "Next stays disabled, so the key step cannot be skipped");
        w.Close(); await Settle();
    }

    private static async Task Case03_KeyBesideVaultWarns()
    {
        const string name = "03 saving the key beside the vault warns";
        var vault = Path.Combine(_dir, "case03", "v.vhdx");
        var w = await WizardAtKeyStep("case03", vault);
        var key = Path.Combine(Path.GetDirectoryName(vault)!, "key.txt");
        File.WriteAllText(key, "x");
        SetPrivate(w, "_keyPath", key);
        Invoke(w, "UpdateKeyGate");
        await Settle();
        var warn = Get<TextBlock>(w, "KeyWarning");
        Check(name, warn.Visibility == Visibility.Visible,
            "no warning for a key stored in the vault's own folder", warn.Text);
        w.Close(); await Settle();
    }

    private static async Task Case04_CloudPathWarns()
    {
        const string name = "04 cloud-synced vault path warns";
        var (store, _, _, engine) = NewEnv("case04");
        var w = new WizardWindow(store, new VaultConfig(), engine) { Left = -3000, Top = -3000 };
        w.Show(); await Settle();
        Set(w, "PathBox", @"C:\Users\Example\Google Drive\vault.vhdx");
        await Settle();
        var warn = Get<TextBlock>(w, "CloudWarning");
        Check(name, warn.Visibility == Visibility.Visible,
            "no warning for a vault placed in a synced folder", warn.Text);
        w.Close(); await Settle();
    }

    // ---- 5: wrong password then right ------------------------------------

    private static async Task Case05_WrongThenRightPassword()
    {
        const string name = "05 wrong password, then the right one";
        var (store, config, runner, engine) = NewEnv("case05");
        var src = Path.Combine(_dir, "case05", "note.txt");
        File.WriteAllText(src, "secret");
        var vault = Path.Combine(_dir, "case05", "vault-contents");
        Directory.CreateDirectory(vault);

        var unlocked = false;
        runner.Handler = (script, stdin) =>
        {
            if (script.Contains("Unlock-BitLocker"))
            {
                if (stdin.Contains("hunter2"))
                    return new ProcessResult(1, "", "The password did not unlock the volume.");
                unlocked = true;
                return new ProcessResult(0, "{\"ok\":true}", "");
            }
            return new ProcessResult(0, unlocked ? UnlockedAt(vault) : "{\"state\":\"MountedLocked\",\"drive\":\"V:\"}", "");
        };

        var main = new MainWindow(store, config, engine) { Left = -3000, Top = -3000 };
        main.Show(); await Settle();

        using var prompts = new PasswordPromptWatcher("hunter2", "correct horse battery staple");
        prompts.Start();
        await main.HandleDropAsync(new[] { src });
        await Settle(800);

        Check(name, prompts.Fills == 2 && prompts.SawError && unlocked,
            $"fills={prompts.Fills} sawInlineError={prompts.SawError} unlocked={unlocked}",
            "first attempt rejected inline, prompt stayed open, second attempt unlocked");
        Teardown(main);
        main.Close(); await Settle();
    }

    // ---- 6: folder structure ---------------------------------------------

    private static async Task Case06_FolderStructurePreserved()
    {
        const string name = "06 dropped folder keeps its structure";
        var (store, config, runner, engine) = NewEnv("case06");
        var root = Path.Combine(_dir, "case06", "drop-me");
        Directory.CreateDirectory(Path.Combine(root, "inner", "deeper"));
        File.WriteAllText(Path.Combine(root, "top.txt"), "top");
        File.WriteAllText(Path.Combine(root, "inner", "mid.txt"), "mid");
        File.WriteAllText(Path.Combine(root, "inner", "deeper", "low.txt"), "low");
        var vault = Path.Combine(_dir, "case06", "vault-contents");
        Directory.CreateDirectory(vault);
        runner.Status = UnlockedAt(vault);

        var main = new MainWindow(store, config, engine) { Left = -3000, Top = -3000 };
        main.Show(); await Settle();
        await main.HandleDropAsync(new[] { root });
        await Settle(700);

        var ok = File.Exists(Path.Combine(vault, "drop-me", "top.txt"))
              && File.Exists(Path.Combine(vault, "drop-me", "inner", "mid.txt"))
              && File.Exists(Path.Combine(vault, "drop-me", "inner", "deeper", "low.txt"));
        Check(name, ok, "nested files did not land in the same shape",
            "top.txt, inner/mid.txt and inner/deeper/low.txt all present");
        Teardown(main);
        main.Close(); await Settle();
    }

    // ---- 7: move mode with a locked original ------------------------------

    private static async Task Case07_MoveModeWithLockedFile()
    {
        const string name = "07 move mode with the original held open elsewhere";
        var (store, config, runner, engine) = NewEnv("case07");
        var src = Path.Combine(_dir, "case07", "busy.txt");
        File.WriteAllText(src, "held open by another app");
        var vault = Path.Combine(_dir, "case07", "vault-contents");
        Directory.CreateDirectory(vault);
        runner.Status = UnlockedAt(vault);

        var main = new MainWindow(store, config, engine) { Left = -3000, Top = -3000 };
        main.Show(); await Settle();
        Get<CheckBox>(main, "MoveToggle").IsChecked = true;
        await Settle();

        using (new FileStream(src, FileMode.Open, FileAccess.Read, FileShare.Read))
        {
            await main.HandleDropAsync(new[] { src });
            await Settle(700);
        }

        var copied = File.Exists(Path.Combine(vault, "busy.txt"));
        var originalKept = File.Exists(src);
        var told = Get<TextBlock>(main, "ResultText").Text;
        Check(name, copied && originalKept && told.Contains("busy.txt"),
            $"copied={copied} originalKept={originalKept} message='{told}'",
            "copy verified, original left in place, message names the file");
        Teardown(main);
        main.Close(); await Settle();
    }

    // ---- 8: too big -------------------------------------------------------

    private static async Task Case08_TooBigForVault(MessageBoxWatcher boxes)
    {
        const string name = "08 drop larger than the free space is refused";
        var (store, config, runner, engine) = NewEnv("case08");
        var src = Path.Combine(_dir, "case08", "large.bin");
        File.WriteAllBytes(src, new byte[400_000]);
        var vault = Path.Combine(_dir, "case08", "vault-contents");
        Directory.CreateDirectory(vault);
        runner.Status = "{\"state\":\"Unlocked\",\"drive\":\"" + vault.Replace("\\", "\\\\") + "\",\"freeBytes\":1024}";

        var main = new MainWindow(store, config, engine) { Left = -3000, Top = -3000 };
        main.Show(); await Settle();
        var before = boxes.Seen.Count;
        await main.HandleDropAsync(new[] { src });
        await Settle(800);

        var warned = boxes.Seen.Skip(before).Any(t => t.Contains("Not enough space"));
        var copiedAnyway = File.Exists(Path.Combine(vault, "large.bin"));
        Check(name, warned && !copiedAnyway,
            $"warned={warned} copiedAnyway={copiedAnyway} dialogs=[{string.Join(" | ", boxes.Seen.Skip(before))}]",
            "refused up front, nothing written to the vault");
        Teardown(main);
        main.Close(); await Settle();
    }

    // ---- 9: auto-lock -----------------------------------------------------

    private static async Task Case09_AutoLockFires()
    {
        const string name = "09 auto-lock fires after the idle window";
        var (store, config, runner, engine) = NewEnv("case09");
        config.AutoLockMinutes = 1;
        store.Save(config);
        var locked = false;
        runner.Handler = (script, _) =>
        {
            if (IsLockCall(script)) locked = true;
            return new ProcessResult(0, locked ? "{\"state\":\"Locked\"}" : UnlockedJson, "");
        };

        var main = new MainWindow(store, config, engine) { Left = -3000, Top = -3000 };
        main.Show();
        await Settle(500);

        // Wind the countdown back so the next tick is already overdue, rather
        // than idling the harness for a real minute.
        SetPrivate(main, "_countdown",
            new Core.Locking.LockCountdown(TimeSpan.FromMinutes(1), DateTime.UtcNow.AddMinutes(-5)));
        await Settle(13_000); // the idle timer ticks every 10s

        Check(name, locked, "still unlocked after the idle window elapsed",
            "idle timer locked the vault with no user action");
        Teardown(main);
        main.Close(); await Settle();
    }

    // ---- 10-11: tray ------------------------------------------------------

    private static async Task Case10_CloseMinimisesToTray()
    {
        const string name = "10 closing minimises to the tray";
        var (store, config, runner, engine) = NewEnv("case10");
        config.MinimiseToTray = true;
        store.Save(config);
        var main = new MainWindow(store, config, engine) { Left = -3000, Top = -3000 };
        main.Show(); await Settle();

        main.Close();
        await Settle(500);

        var stillAlive = Application.Current.Windows.OfType<MainWindow>().Contains(main);
        var hidden = !main.IsVisible;
        Check(name, stillAlive && hidden, $"stillRunning={stillAlive} hidden={hidden}",
            "hidden rather than closed, still running behind the tray icon");

        main.Show(); await Settle(200);
        Check("10b restoring from the tray", main.IsVisible, "window did not come back", "restores to view");

        Teardown(main);
        main.Close(); await Settle();
    }

    private static async Task Case11_ExitLocksFirst()
    {
        const string name = "11 exit locks the vault before quitting";
        var (store, config, runner, engine) = NewEnv("case11");
        var locked = false;
        runner.Handler = (script, _) =>
        {
            if (IsLockCall(script)) locked = true;
            return new ProcessResult(0, locked ? "{\"state\":\"Locked\"}" : UnlockedJson, "");
        };
        var main = new MainWindow(store, config, engine) { Left = -3000, Top = -3000 };
        main.Show(); await Settle(400);

        await main.LockNowAsync();  // the shared path behind tray Exit and window close
        await Settle(400);

        Check(name, locked, "exit path did not lock an unlocked vault",
            "lock issued before shutdown, nothing left mounted");
        Teardown(main);
        main.Close(); await Settle();
    }

    // ---- 12: crash recovery ----------------------------------------------

    private static async Task Case12_StartupOffersToLock(MessageBoxWatcher boxes)
    {
        const string name = "12 relaunch offers to lock a vault left open";
        var (store, config, runner, engine) = NewEnv("case12");
        var lockedAfterYes = false;
        runner.Handler = (script, _) =>
        {
            if (IsLockCall(script)) lockedAfterYes = true;
            return new ProcessResult(0, lockedAfterYes ? "{\"state\":\"Locked\"}" : UnlockedJson, "");
        };

        var before = boxes.Seen.Count;
        boxes.AnswerYes = true;
        var main = new MainWindow(store, config, engine) { Left = -3000, Top = -3000 };
        main.Show();
        await Settle(1500);

        var asked = boxes.Seen.Skip(before).Any(t => t.Contains("left open from a previous session"));
        Check(name, asked && lockedAfterYes,
            $"asked={asked} lockedAfterYes={lockedAfterYes} dialogs=[{string.Join(" | ", boxes.Seen.Skip(before))}]",
            "spotted the vault left open and locked it when told to");
        Teardown(main);
        main.Close(); await Settle();
    }

    // ---- 13: session ending ----------------------------------------------

    private static async Task Case13_SessionEndingLocks()
    {
        const string name = "13 signing out of Windows locks the vault";
        var (store, config, runner, engine) = NewEnv("case13");
        var locked = false;
        runner.Handler = (script, _) =>
        {
            if (IsLockCall(script)) locked = true;
            return new ProcessResult(0, locked ? "{\"state\":\"Locked\"}" : UnlockedJson, "");
        };
        var main = new MainWindow(store, config, engine) { Left = -3000, Top = -3000 };
        main.Show(); await Settle(400);

        // Windows will not raise SessionEnding on demand, so this drives the
        // same call the handler makes and separately proves the wiring exists.
        await main.LockNowAsync();
        await Settle(300);

        var root = new DirectoryInfo(AppContext.BaseDirectory);
        while (root is not null && !File.Exists(Path.Combine(root.FullName, "VaultDrop.sln")))
            root = root.Parent;
        var wired = root is not null && File.ReadAllText(
            Path.Combine(root.FullName, "src", "VaultDrop", "App.xaml.cs")).Contains("SessionEnding");
        Check(name, locked && wired, $"lockWorks={locked} handlerWired={wired}",
            "SessionEnding wired in App.xaml.cs, and the call it makes does lock");
        Teardown(main);
        main.Close(); await Settle();
    }

    // ---- 14: second-PC enrolment -----------------------------------------

    private static async Task Case14_ExistingVaultAddsThisPc()
    {
        const string name = "14 existing vault adds this PC without replacing other protectors";
        var (store, _, _, _) = NewEnv("case14");
        var existing = Path.Combine(_dir, "case14", "vault.vhdx");
        var broker = new FakeBroker();
        var installer = new FakeInstaller();
        var window = new WizardWindow(store, new VaultConfig(), broker, new FakeHello(), installer)
        { Left = -3000, Top = -3000 };
        window.Show(); await Settle();

        Click(window, "UseExistingButton");
        Set(window, "PathBox", existing);
        Click(window, "NextButton"); await Settle();
        Click(window, "NextButton"); await Settle();
        SetPw(window, "ExistingRecoveryBox",
            "111111-222222-333333-444444-555555-666666-777777-888888");
        Click(window, "NextButton"); await Settle();
        Click(window, "NextButton"); await Settle(800);

        var configured = store.Load().VhdPath;
        var done = Get<TextBlock>(window, "DoneText").Text;
        Check(name,
            broker.ExistingEnrolments == 1
            && broker.RecoveryPassword?.StartsWith("111111", StringComparison.Ordinal) == true
            && installer.InstalledPath == existing
            && configured == existing
            && done.Contains("other enrolled PCs still work", StringComparison.Ordinal),
            $"enrolments={broker.ExistingEnrolments} installed='{installer.InstalledPath}' configured='{configured}' done='{done}'",
            "Hello approval and the recovery key add this PC; the wizard promises no protector replacement");
        window.Close(); await Settle();
    }

    // ---- 15: recovery re-enrolment transaction ---------------------------

    private static async Task Case15_InvalidRecoveryNeverReplacesHello()
    {
        const string name = "15 invalid recovery is rejected before replacing Hello";
        var (store, config, _, _) = NewEnv("case15");
        var broker = new FakeBroker
        {
            RecoveryFailure = new BrokerClientException(BrokerErrorCodes.OperationFailed,
                "The recovery key did not unlock the vault."),
            ReenrolFailure = new BrokerClientException(BrokerErrorCodes.OperationFailed,
                "The recovery key did not unlock the vault."),
        };
        var hello = new FakeHello();
        var main = new MainWindow(store, config, broker, hello) { Left = -3000, Top = -3000 };
        main.Show(); await Settle(300);

        using (var recovery = new RecoveryKeyWindowWatcher(
                   "111111-222222-333333-444444-555555-666666-777777-888888"))
        {
            Click(main, "RecoveryButton");
            await Settle(900);
        }

        Check(name,
            broker.RecoveryUnlocks == 1
            && broker.RecoveryReenrolments == 0
            && hello.ReplaceCalls == 0
            && hello.ActiveCredential == "original",
            $"recoveryChecks={broker.RecoveryUnlocks} commits={broker.RecoveryReenrolments} " +
            $"replaceCalls={hello.ReplaceCalls} active={hello.ActiveCredential}",
            "the recovery key is proven before any new Hello credential is created");
        Teardown(main);
        main.Close(); await Settle();
    }

    private static async Task Case16_BrokerFailureRetainsOriginalHello()
    {
        const string name = "16 failed re-enrol commit retains the original Hello credential";
        var (store, config, _, _) = NewEnv("case16");
        var broker = new FakeBroker
        {
            ReenrolFailure = new BrokerClientException(BrokerErrorCodes.OperationFailed,
                "The broker could not commit the new Windows Hello key."),
        };
        var hello = new FakeHello();
        var main = new MainWindow(store, config, broker, hello) { Left = -3000, Top = -3000 };
        main.Show(); await Settle(300);

        using (var recovery = new RecoveryKeyWindowWatcher(
                   "111111-222222-333333-444444-555555-666666-777777-888888"))
        {
            Click(main, "RecoveryButton");
            await Settle(900);
        }

        Check(name,
            broker.RecoveryUnlocks == 1
            && broker.RecoveryReenrolments == 1
            && broker.BrokerLocks == 2
            && hello.ActiveCredential == "original",
            $"recoveryChecks={broker.RecoveryUnlocks} commits={broker.RecoveryReenrolments} " +
            $"locks={broker.BrokerLocks} active={hello.ActiveCredential}",
            "the vault closes before Hello and again after an ambiguous broker commit failure");
        Teardown(main);
        main.Close(); await Settle();
    }

    private static async Task Case17_RestartFallsBackWhenPendingKeyIsMissing()
    {
        const string name = "17 restart falls back when the pending Hello key is missing";
        var dir = Path.Combine(_dir, "case17");
        Directory.CreateDirectory(dir);
        var platform = new FakeWindowsHelloPlatform();
        platform.Seed(FakeWindowsHelloPlatform.SlotAName, new byte[] { 1, 2, 3 });
        var firstProcess = new WindowsHelloCredential(platform, dir);
        _ = await firstProcess.GetOrEnrolAsync(null!);
        _ = await firstProcess.PrepareReplacementAsync(null!);

        // Simulate Windows losing the inactive key after the transaction marker
        // was durably written, then construct a new object as a restarted app.
        platform.Remove(FakeWindowsHelloPlatform.SlotBName);
        var restarted = new WindowsHelloCredential(platform, dir);
        var broker = new FakeBroker();
        var unlocked = false;
        try
        {
            unlocked = await new WindowsHelloUnlockWorkflow(broker, restarted)
                .RunAsync(null!) is not null;
        }
        catch (WindowsHelloException) { }

        var candidates = restarted.GetUnlockCandidates();
        Check(name,
            unlocked
            && platform.SignedCredentials.SequenceEqual(new[]
            {
                FakeWindowsHelloPlatform.SlotBName,
                FakeWindowsHelloPlatform.SlotAName,
            })
            && candidates.SequenceEqual(new[] { WindowsHelloCredentialSlot.A })
            && platform.Contains(FakeWindowsHelloPlatform.SlotAName),
            $"unlocked={unlocked} signed=[{string.Join(",", platform.SignedCredentials)}] " +
            $"candidates=[{string.Join(",", candidates)}]",
            "the original credential is retried and the stale pending marker is cleared");
    }

    private static async Task Case18_SlotMarkerIsAtomicAndContainsNoKeyMaterial()
    {
        const string name = "18 Hello slot transition durably commits B before retiring A";
        var dir = Path.Combine(_dir, "case18");
        Directory.CreateDirectory(dir);
        var markerPath = Path.Combine(dir, "hello-slot.v1");
        var platform = new FakeWindowsHelloPlatform();
        platform.Seed(FakeWindowsHelloPlatform.SlotAName, new byte[] { 1, 2, 3 });
        string? markerWhenSlotARetired = null;
        platform.BeforeDelete = credentialName =>
        {
            if (credentialName == FakeWindowsHelloPlatform.SlotAName)
                markerWhenSlotARetired = File.ReadAllText(markerPath);
        };
        var hello = new WindowsHelloCredential(platform, dir);
        _ = await hello.GetOrEnrolAsync(null!);
        var prepared = await hello.PrepareReplacementAsync(null!);
        var pendingMarker = File.ReadAllText(markerPath);
        var pendingTemps = Directory.GetFiles(dir, ".hello-slot.v1.*.tmp");

        await hello.CommitReplacementAsync(prepared);

        var committedMarker = File.ReadAllText(markerPath);
        var committedTemps = Directory.GetFiles(dir, ".hello-slot.v1.*.tmp");
        var restarted = new WindowsHelloCredential(platform, dir);
        var committedCandidates = restarted.GetUnlockCandidates();
        Check(name,
            pendingMarker == "A>B"
            && committedMarker == "B"
            && markerWhenSlotARetired == "B"
            && pendingTemps.Length == 0
            && committedTemps.Length == 0
            && !pendingMarker.Contains(Convert.ToBase64String(prepared.PublicKey),
                StringComparison.Ordinal)
            && !platform.Contains(FakeWindowsHelloPlatform.SlotAName)
            && platform.Contains(FakeWindowsHelloPlatform.SlotBName)
            && committedCandidates.SequenceEqual(new[] { WindowsHelloCredentialSlot.B }),
            $"pending='{pendingMarker}' committed='{committedMarker}' " +
            $"atRetirement='{markerWhenSlotARetired}' " +
            $"pendingTemps={pendingTemps.Length} committedTemps={committedTemps.Length} " +
            $"restartCandidates=[{string.Join(",", committedCandidates)}]",
            "the durable A>B to B marker switch is restart-visible before the old key is retired");
    }

    private static async Task Case19_PostCommitMarkerFailureRecoversOnRestart()
    {
        const string name = "19 post-commit marker failure recovers on restart";
        var dir = Path.Combine(_dir, "case19");
        Directory.CreateDirectory(dir);
        var markerPath = Path.Combine(dir, "hello-slot.v1");
        var platform = new FakeWindowsHelloPlatform();
        platform.Seed(FakeWindowsHelloPlatform.SlotAName, new byte[] { 1, 2, 3 });
        var firstProcess = new WindowsHelloCredential(platform, dir);
        _ = await firstProcess.GetOrEnrolAsync(null!);
        var pending = await firstProcess.PrepareReplacementAsync(null!);
        var switchFailed = false;
        using (var markerLock = new FileStream(markerPath, FileMode.Open, FileAccess.Read,
                   FileShare.None))
        {
            try { await firstProcess.CommitReplacementAsync(pending); }
            catch (WindowsHelloException) { switchFailed = true; }
        }

        var restarted = new WindowsHelloCredential(platform, dir);
        var before = restarted.GetUnlockCandidates().ToArray();
        var status = await new WindowsHelloUnlockWorkflow(new FakeBroker(), restarted)
            .RunAsync(null!);
        var after = restarted.GetUnlockCandidates().ToArray();

        Check(name,
            switchFailed
            && status is not null
            && before.SequenceEqual(new[]
            {
                WindowsHelloCredentialSlot.B,
                WindowsHelloCredentialSlot.A,
            })
            && after.SequenceEqual(new[] { WindowsHelloCredentialSlot.B })
            && !platform.Contains(FakeWindowsHelloPlatform.SlotAName),
            $"switchFailed={switchFailed} before=[{string.Join(",", before)}] " +
            $"after=[{string.Join(",", after)}]",
            "the pending key stays available and becomes active after its first successful unlock");
    }

    private static async Task Case20_ExistingRecoveryDestinationBlocksCreation()
    {
        const string name = "20 an existing recovery destination blocks vault creation";
        var (store, _, _, _) = NewEnv("case20");
        var dir = Path.Combine(_dir, "case20");
        var target = Path.Combine(dir, $"created-{Guid.NewGuid():N}.vhdx");
        var keyPath = Path.Combine(dir, "existing-recovery.txt");
        File.WriteAllText(keyPath, "keep this file");
        var broker = new FakeBroker();
        var window = new WizardWindow(store, new VaultConfig(), broker, new FakeHello(),
            new FakeInstaller())
        {
            Left = -3000,
            Top = -3000,
        };
        window.Show();
        await Settle();

        Set(window, "PathBox", target);
        Click(window, "NextButton"); await Settle();
        Click(window, "NextButton"); await Settle();
        SetPrivate(window, "_keyPath", keyPath);
        Set(window, "KeyPathBox", keyPath);
        Invoke(window, "UpdateKeyGate");
        Click(window, "NextButton"); await Settle();
        Click(window, "NextButton"); await Settle(800);

        var back = Get<Button>(window, "BackButton");
        var backOffered = back.Visibility == Visibility.Visible && back.IsEnabled;
        if (backOffered)
        {
            Click(window, "BackButton");
            await Settle();
        }
        var returnedToRecoveryLocation =
            Get<TextBlock>(window, "StepLabel").Text == "Step 3 of 4"
            && Get<TextBox>(window, "KeyPathBox").Text == keyPath;

        Check(name,
            broker.CreateCompletions == 0
            && File.ReadAllText(keyPath) == "keep this file"
            && !File.Exists(target)
            && backOffered
            && returnedToRecoveryLocation,
            $"createCalls={broker.CreateCompletions} key='{File.ReadAllText(keyPath)}' " +
            $"vaultExists={File.Exists(target)} backOffered={backOffered} " +
            $"returned={returnedToRecoveryLocation}",
            "the failed destination is untouched and setup visibly returns to the recovery-location step");
        window.Close(); await Settle();
    }

    private static async Task Case21_UnsavedRecoveryRemainsVisibleAndRetryDoesNotRecreate()
    {
        const string name = "21 an unsaved one-time recovery key remains visible";
        var (store, _, _, _) = NewEnv("case21");
        var dir = Path.Combine(_dir, "case21");
        var target = Path.Combine(dir, $"created-{Guid.NewGuid():N}.vhdx");
        var keyPath = Path.Combine(dir, $"recovery-{Guid.NewGuid():N}.txt");
        WizardWindow? window = null;
        var broker = new FakeBroker
        {
            BeforeCreateCompletion = () =>
                GetPrivate<RecoveryKeyExportReservation>(window!, "_keyReservation").Dispose(),
        };
        window = new WizardWindow(store, new VaultConfig(), broker, new FakeHello(),
            new FakeInstaller())
        {
            Left = -3000,
            Top = -3000,
        };
        window.Show();
        await Settle();

        Set(window, "PathBox", target);
        Click(window, "NextButton"); await Settle();
        Click(window, "NextButton"); await Settle();
        SetPrivate(window, "_keyPath", keyPath);
        Invoke(window, "UpdateKeyGate");
        Click(window, "NextButton"); await Settle();
        Click(window, "NextButton"); await Settle(800);
        Click(window, "NextButton"); await Settle(400);

        var key = Get<TextBox>(window, "PendingRecoveryKeyBox").Text;
        var panelVisible = Get<Border>(window, "PendingRecoveryPanel").Visibility == Visibility.Visible;
        window.Close();
        await Settle();
        var closeBlocked = window.IsVisible;
        Check(name,
            broker.CreateCompletions == 1
            && key.StartsWith("111111", StringComparison.Ordinal)
            && panelVisible
            && closeBlocked,
            $"createCalls={broker.CreateCompletions} key='{key}' panelVisible={panelVisible} closeBlocked={closeBlocked}",
            "retry keeps the generated key on screen and cannot run vault creation a second time");

        SetPrivate(window, "_recoverySaved", true);
        window.Close(); await Settle();
    }

    private static async Task Case22_CloseCannotAbandonCreationWithAReservedKeyFile()
    {
        const string name = "22 setup cannot close while vault creation owns the recovery destination";
        var (store, _, _, _) = NewEnv("case22");
        var dir = Path.Combine(_dir, "case22");
        var target = Path.Combine(dir, $"created-{Guid.NewGuid():N}.vhdx");
        var keyPath = Path.Combine(dir, $"recovery-{Guid.NewGuid():N}.txt");
        var gate = new TaskCompletionSource<bool>(TaskCreationOptions.RunContinuationsAsynchronously);
        var broker = new FakeBroker { CreateGate = gate };
        var window = new WizardWindow(store, new VaultConfig(), broker, new FakeHello(),
            new FakeInstaller())
        {
            Left = -3000,
            Top = -3000,
        };
        window.Show();
        await Settle();

        Set(window, "PathBox", target);
        Click(window, "NextButton"); await Settle();
        Click(window, "NextButton"); await Settle();
        SetPrivate(window, "_keyPath", keyPath);
        Invoke(window, "UpdateKeyGate");
        Click(window, "NextButton"); await Settle();
        Click(window, "NextButton"); await Settle(400);

        window.Close();
        await Settle();
        var closeBlocked = window.IsVisible;
        gate.TrySetResult(true);
        await Settle(800);
        Check(name,
            broker.CreateCompletions == 1 && closeBlocked,
            $"createCalls={broker.CreateCompletions} closeBlocked={closeBlocked}",
            "the reserved destination and setup window stay alive until the one-time key is saved");

        if (window.IsVisible) window.Close();
        await Settle();
    }

    private static async Task Case23_NullCreateResponseRetriesBrokerDelivery()
    {
        const string name = "23 a null create response retries the broker delivery transaction";
        var (store, _, _, _) = NewEnv("case23");
        var dir = Path.Combine(_dir, "case23");
        var target = Path.Combine(dir, $"created-{Guid.NewGuid():N}.vhdx");
        var keyPath = Path.Combine(dir, $"recovery-{Guid.NewGuid():N}.txt");
        var broker = new FakeBroker { ReturnNullCreateOnce = true };
        var window = new WizardWindow(store, new VaultConfig(), broker, new FakeHello(),
            new FakeInstaller())
        {
            Left = -3000,
            Top = -3000,
        };
        window.Show();
        await Settle();

        Set(window, "PathBox", target);
        Click(window, "NextButton"); await Settle();
        Click(window, "NextButton"); await Settle();
        SetPrivate(window, "_keyPath", keyPath);
        Invoke(window, "UpdateKeyGate");
        Click(window, "NextButton"); await Settle();
        Click(window, "NextButton"); await Settle(700);
        var retryEnabled = Get<Button>(window, "NextButton").IsEnabled;

        Click(window, "NextButton"); await Settle(1000);

        var saved = File.Exists(keyPath) ? File.ReadAllText(keyPath) : "";
        Check(name,
            retryEnabled
            && broker.CreateCompletions == 2
            && broker.PhysicalCreates == 1
            && broker.RecoveryAcknowledgements == 1
            && saved.Contains("111111-222222", StringComparison.Ordinal)
            && Get<TextBlock>(window, "DoneText").Visibility == Visibility.Visible,
            $"retryEnabled={retryEnabled} requests={broker.CreateCompletions} " +
            $"physical={broker.PhysicalCreates} acks={broker.RecoveryAcknowledgements} saved={saved.Length}",
            "an empty response is retryable and the broker returns its existing pending key");
        window.Close(); await Settle();
    }

    private static async Task Case24_DisconnectResumesDeliveryAfterWizardRestart()
    {
        const string name = "24 a disconnected create response resumes after setup restarts";
        var (store, _, _, _) = NewEnv("case24");
        var dir = Path.Combine(_dir, "case24");
        var target = Path.Combine(dir, $"created-{Guid.NewGuid():N}.vhdx");
        var abandonedKeyPath = Path.Combine(dir, $"abandoned-{Guid.NewGuid():N}.txt");
        var savedKeyPath = Path.Combine(dir, $"recovery-{Guid.NewGuid():N}.txt");
        var broker = new FakeBroker { DisconnectAfterCreateOnce = true };
        var first = new WizardWindow(store, new VaultConfig(), broker, new FakeHello(),
            new FakeInstaller())
        {
            Left = -3000,
            Top = -3000,
        };
        first.Show();
        await Settle();

        Set(first, "PathBox", target);
        Click(first, "NextButton"); await Settle();
        Click(first, "NextButton"); await Settle();
        SetPrivate(first, "_keyPath", abandonedKeyPath);
        Invoke(first, "UpdateKeyGate");
        Click(first, "NextButton"); await Settle();
        Click(first, "NextButton"); await Settle(700);
        first.Close(); await Settle();
        var firstClosed = !first.IsVisible;
        var abandonedReservationRemoved = !File.Exists(abandonedKeyPath);

        broker.BrokerAvailable = true;
        var restarted = new WizardWindow(store, new VaultConfig(), broker, new FakeHello(),
            new FakeInstaller())
        {
            Left = -3000,
            Top = -3000,
        };
        restarted.Show();
        await Settle();
        Set(restarted, "PathBox", target);
        Click(restarted, "NextButton"); await Settle();
        Click(restarted, "NextButton"); await Settle();
        SetPrivate(restarted, "_keyPath", savedKeyPath);
        Invoke(restarted, "UpdateKeyGate");
        Click(restarted, "NextButton"); await Settle();
        Click(restarted, "NextButton"); await Settle(1000);

        var saved = File.Exists(savedKeyPath) ? File.ReadAllText(savedKeyPath) : "";
        Check(name,
            firstClosed
            && abandonedReservationRemoved
            && broker.CreateCompletions == 2
            && broker.PhysicalCreates == 1
            && broker.RecoveryAcknowledgements == 1
            && saved.Contains("111111-222222", StringComparison.Ordinal),
            $"firstClosed={firstClosed} abandonedRemoved={abandonedReservationRemoved} " +
            $"requests={broker.CreateCompletions} physical={broker.PhysicalCreates} " +
            $"acks={broker.RecoveryAcknowledgements} saved={saved.Length}",
            "the restarted wizard reclaims broker-held recovery delivery without recreating the vault");
        restarted.Close(); await Settle();
    }

    private static async Task Case25_AcknowledgementFollowsExportAndRetriesWithoutRecreating()
    {
        const string name = "25 recovery acknowledgement follows durable export and is retryable";
        var (store, _, _, _) = NewEnv("case25");
        var dir = Path.Combine(_dir, "case25");
        var target = Path.Combine(dir, $"created-{Guid.NewGuid():N}.vhdx");
        var keyPath = Path.Combine(dir, $"recovery-{Guid.NewGuid():N}.txt");
        var exportSeenBeforeEveryAck = true;
        var broker = new FakeBroker
        {
            DisconnectAfterAcknowledgementOnce = true,
            BeforeRecoveryAcknowledgement = () =>
            {
                exportSeenBeforeEveryAck &= File.Exists(keyPath)
                    && new FileInfo(keyPath).Length > 0;
            },
        };
        var window = new WizardWindow(store, new VaultConfig(), broker, new FakeHello(),
            new FakeInstaller())
        {
            Left = -3000,
            Top = -3000,
        };
        window.Show();
        await Settle();

        Set(window, "PathBox", target);
        Click(window, "NextButton"); await Settle();
        Click(window, "NextButton"); await Settle();
        SetPrivate(window, "_keyPath", keyPath);
        Invoke(window, "UpdateKeyGate");
        Click(window, "NextButton"); await Settle();
        Click(window, "NextButton"); await Settle(900);
        var retryLabel = Get<Button>(window, "NextButton").Content?.ToString();

        Click(window, "NextButton"); await Settle(800);

        Check(name,
            exportSeenBeforeEveryAck
            && retryLabel == "Retry confirmation"
            && broker.CreateCompletions == 1
            && broker.PhysicalCreates == 1
            && broker.RecoveryAcknowledgements == 2
            && Get<TextBlock>(window, "DoneText").Visibility == Visibility.Visible,
            $"exportBeforeAck={exportSeenBeforeEveryAck} retry='{retryLabel}' " +
            $"requests={broker.CreateCompletions} physical={broker.PhysicalCreates} " +
            $"acks={broker.RecoveryAcknowledgements}",
            "the broker deletes its encrypted pending key only after the saved file is confirmed");
        window.Close(); await Settle();
    }

    private static async Task Case26_HostProtectionWarningsAreHonestAndStateful()
    {
        const string name = "26 host-protection warnings report the real limits";
        var (store, config, _, _) = NewEnv("case26");
        var broker = new FakeBroker
        {
            Status = new VaultStatus(
                VaultState.Locked,
                null,
                null,
                config.VhdPath,
                MachineSecretProtectionProvider.Software,
                WindowsVolumeEncryptionState.Unprotected),
        };
        var main = new MainWindow(store, config, broker, new FakeHello())
        { Left = -3000, Top = -3000 };
        main.Show();
        await Settle(500);

        broker.Status = broker.Status with
        {
            State = VaultState.Unlocked,
            Drive = "V:",
            FreeBytes = 1_048_576,
        };
        await main.RefreshStatusAsync();
        await Settle();

        var summary = Get<TextBlock>(main, "SecuritySummary").Text;
        var warning = Get<TextBlock>(main, "SecurityWarning").Text;
        var risksShown = Get<Border>(main, "SecurityPanel").Visibility == Visibility.Visible
            && summary.Contains("Software KSP", StringComparison.Ordinal)
            && summary.Contains("not encrypted", StringComparison.Ordinal)
            && warning.Contains("Physical theft", StringComparison.Ordinal)
            && warning.Contains("offline replacement", StringComparison.Ordinal)
            && warning.Contains("MFA", StringComparison.Ordinal)
            && warning.Contains("weaker than TPM-backed", StringComparison.Ordinal)
            && warning.Contains("Automatic sleep is blocked", StringComparison.Ordinal)
            && warning.Contains("forced sleep or hibernation", StringComparison.Ordinal);

        broker.Status = new VaultStatus(
            VaultState.Locked,
            null,
            null,
            config.VhdPath,
            MachineSecretProtectionProvider.Tpm,
            WindowsVolumeEncryptionState.Protected);
        await main.RefreshStatusAsync();
        await Settle();
        var protectedSummary = Get<TextBlock>(main, "SecuritySummary").Text;
        var warningCleared = Get<TextBlock>(main, "SecurityWarning").Visibility
            == Visibility.Collapsed;

        broker.Status = new VaultStatus(VaultState.Locked, null, null, config.VhdPath);
        await main.RefreshStatusAsync();
        await Settle();
        var unknownWarning = Get<TextBlock>(main, "SecurityWarning").Text;
        var unknownShown = unknownWarning.Contains(
                "Windows drive encryption could not be confirmed", StringComparison.Ordinal)
            && unknownWarning.Contains(
                "key-protection provider could not be confirmed", StringComparison.Ordinal);

        Check(name,
            risksShown
            && protectedSummary.Contains("TPM-backed", StringComparison.Ordinal)
            && protectedSummary.Contains("Windows drive protected", StringComparison.Ordinal)
            && warningCleared
            && unknownShown,
            $"risksShown={risksShown} summary='{summary}' warning='{warning}' " +
            $"protectedSummary='{protectedSummary}' warningCleared={warningCleared} " +
            $"unknownShown={unknownShown}",
            "software/unencrypted/open warnings are explicit, clear when protected, and Unknown remains visible");
        Teardown(main);
        main.Close();
        await Settle();
    }

    private static async Task Case27_MissingVaultParentIsCreatedBeforePrivilegedSetup()
    {
        const string name = "27 missing vault parent is created before privileged setup";
        var (store, _, _, _) = NewEnv("case27");
        var missingParent = Path.Combine(_dir, "case27",
            $"default-{Guid.NewGuid():N}", "VaultDrop");
        var target = Path.Combine(missingParent, "vault.vhdx");
        var broker = new FakeBroker();
        var installer = new FakeInstaller();
        var window = new WizardWindow(store, new VaultConfig(), broker, new FakeHello(), installer)
        { Left = -3000, Top = -3000 };
        window.Show();
        await Settle();

        Set(window, "PathBox", target);
        Click(window, "NextButton");
        await Settle();

        Check(name,
            Directory.Exists(missingParent)
            && installer.InstalledPath is null
            && broker.CreateCompletions == 0,
            $"parentExists={Directory.Exists(missingParent)} " +
            $"installerPath='{installer.InstalledPath}' brokerCreates={broker.CreateCompletions}",
            "the unelevated wizard creates the parent before installer or broker work can begin");
        window.Close();
        await Settle();
    }

    private static async Task Case28_ExitRefusesToQuitWhenLockCannotBeVerified(
        MessageBoxWatcher boxes)
    {
        const string name = "28 exit stays open when the vault cannot be verified closed";
        var (store, config, _, _) = NewEnv("case28");
        var broker = new FakeBroker
        {
            BrokerAvailable = true,
            Status = new VaultStatus(VaultState.Unlocked, "V:", 1048576, config.VhdPath),
            LockFailure = new BrokerClientException(BrokerErrorCodes.OperationFailed,
                "Injected broker lock failure."),
        };
        var main = new MainWindow(store, config, broker, new FakeHello())
        { Left = -3000, Top = -3000 };
        main.Show();
        await Settle(350);
        var before = boxes.Seen.Count;

        await InvokeAsync(main, "ExitAsync");
        await Settle(350);

        var exiting = GetPrivateValue<bool>(main, "_exiting");
        var warning = Get<TextBlock>(main, "ResultText").Text;
        var stayedOpen = Application.Current.Windows.OfType<MainWindow>().Contains(main)
                         && main.IsVisible;
        var explicitWarning = boxes.Seen.Skip(before).Any(message =>
            message.Contains("app will stay open", StringComparison.OrdinalIgnoreCase));
        Check(name,
            broker.BrokerLocks >= 1
            && broker.Status.State == VaultState.Unlocked
            && stayedOpen
            && !exiting
            && explicitWarning
            && warning.Contains("Exit stopped", StringComparison.Ordinal),
            $"locks={broker.BrokerLocks} state={broker.Status.State} stayedOpen={stayedOpen} " +
            $"exiting={exiting} explicitWarning={explicitWarning} warning='{warning}'",
            "a failed lock leaves the UI and tray alive and says that Exit was stopped");
        Teardown(main);
        main.Close();
        await Settle();
    }

    private static async Task Case29_LostExistingEnrolmentResponseRetriesWithoutAddingAProtector()
    {
        const string name =
            "29 lost existing-vault enrolment response retries without another protector";
        var (store, _, _, _) = NewEnv("case29");
        var existing = Path.Combine(_dir, "case29", "imported.vhdx");
        File.WriteAllText(existing, "stand-in for an existing vault");
        var broker = new FakeBroker { DisconnectAfterExistingEnrolmentOnce = true };
        var hello = new FakeHello();
        var window = new WizardWindow(store, new VaultConfig(), broker, hello,
            new FakeInstaller())
        {
            Left = -3000,
            Top = -3000,
        };

        await DriveExistingWizardToCommit(window, existing);
        var retryOffered = Get<Button>(window, "NextButton").IsEnabled
            && Get<TextBlock>(window, "ProgressText").Text.Contains(
                "did not complete", StringComparison.OrdinalIgnoreCase);
        Click(window, "NextButton");
        await Settle(900);

        Check(name,
            retryOffered
            && broker.ExistingEnrolments == 2
            && broker.PhysicalExistingEnrolments == 1
            && broker.ExistingEnrolmentProofs == 1
            && store.Load().VhdPath == existing
            && Get<TextBlock>(window, "DoneText").Visibility == Visibility.Visible,
            $"retry={retryOffered} requests={broker.ExistingEnrolments} " +
            $"physical={broker.PhysicalExistingEnrolments} proofs={broker.ExistingEnrolmentProofs} " +
            $"configured='{store.Load().VhdPath}'",
            "the same Hello credential and recovery key finish setup after the committed response is lost");
        window.Close();
        await Settle();
    }

    private static async Task Case30_PostBrokerConfigLossRestartsWithoutAddingAProtector()
    {
        const string name =
            "30 post-broker config loss restarts without another protector";
        var (store, _, _, _) = NewEnv("case30");
        var dir = Path.Combine(_dir, "case30");
        var configPath = Path.Combine(dir, "config.json");
        var existing = Path.Combine(dir, "imported.vhdx");
        File.WriteAllText(existing, "stand-in for an existing vault");
        var broker = new FakeBroker
        {
            AfterFirstExistingEnrolmentCommit = () =>
            {
                File.Delete(configPath);
                Directory.CreateDirectory(configPath);
            },
        };
        var hello = new FakeHello();
        var first = new WizardWindow(store, new VaultConfig(), broker, hello,
            new FakeInstaller())
        {
            Left = -3000,
            Top = -3000,
        };

        await DriveExistingWizardToCommit(first, existing);
        var configWasNotSaved = Directory.Exists(configPath)
            && Get<Button>(first, "NextButton").Content?.ToString() == "Retry finish";
        first.Close();
        await Settle();

        Directory.Delete(configPath);
        broker.BrokerAvailable = true;
        var restarted = new WizardWindow(store, new VaultConfig(), broker, hello,
            new FakeInstaller())
        {
            Left = -3000,
            Top = -3000,
        };
        await DriveExistingWizardToCommit(restarted, existing);

        Check(name,
            configWasNotSaved
            && broker.ExistingEnrolments == 2
            && broker.PhysicalExistingEnrolments == 1
            && broker.ExistingEnrolmentProofs == 1
            && File.Exists(configPath)
            && store.Load().VhdPath == existing
            && Get<TextBlock>(restarted, "DoneText").Visibility == Visibility.Visible,
            $"configMissing={configWasNotSaved} requests={broker.ExistingEnrolments} " +
            $"physical={broker.PhysicalExistingEnrolments} proofs={broker.ExistingEnrolmentProofs} " +
            $"configFile={File.Exists(configPath)} configured='{store.Load().VhdPath}'",
            "restart re-proves the committed enrolment and saves config without adding a protector");
        restarted.Close();
        await Settle();
    }

    private static async Task DriveExistingWizardToCommit(
        WizardWindow window, string existingPath)
    {
        window.Show();
        await Settle();
        Click(window, "UseExistingButton");
        Set(window, "PathBox", existingPath);
        Click(window, "NextButton");
        await Settle();
        Click(window, "NextButton");
        await Settle();
        SetPw(window, "ExistingRecoveryBox",
            "111111-222222-333333-444444-555555-666666-777777-888888");
        Click(window, "NextButton");
        await Settle();
        Click(window, "NextButton");
        await Settle(900);
    }

    private static async Task Case31_LostHelloBeforeAcknowledgementRepairsAfterRestart()
    {
        const string name =
            "31 saved recovery repairs Hello after pre-acknowledgement reset and restart";
        var dir = Path.Combine(_dir, "case31");
        Directory.CreateDirectory(dir);
        var store = new ConfigStore(dir);
        var target = Path.Combine(dir, $"created-{Guid.NewGuid():N}.vhdx");
        var keyPath = Path.Combine(dir, $"recovery-{Guid.NewGuid():N}.txt");
        var broker = new FakeBroker();
        var hello = new FakeHello { FailOnSignCall = 2 };
        var first = new WizardWindow(store, new VaultConfig(), broker, hello,
            new FakeInstaller())
        {
            Left = -3000,
            Top = -3000,
        };
        first.Show();
        await Settle();

        Set(first, "PathBox", target);
        Click(first, "NextButton"); await Settle();
        Click(first, "NextButton"); await Settle();
        SetPrivate(first, "_keyPath", keyPath);
        Invoke(first, "UpdateKeyGate");
        Click(first, "NextButton"); await Settle();
        Click(first, "NextButton"); await Settle(1000);

        var restartedConfig = store.Load();
        var pendingProperty = restartedConfig.GetType()
            .GetProperty("PendingRecoveryDeliveryId");
        var pendingDeliveryId = pendingProperty?.GetValue(restartedConfig) as string;
        var durableHandoff = File.Exists(keyPath)
            && new FileInfo(keyPath).Length > 0
            && string.Equals(restartedConfig.VhdPath, target,
                StringComparison.OrdinalIgnoreCase)
            && pendingDeliveryId == "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa";
        first.Close();
        await Settle();

        if (!durableHandoff)
        {
            Check(name, false,
                $"key={File.Exists(keyPath)} path='{restartedConfig.VhdPath}' pending='{pendingDeliveryId}'",
                "the saved key and non-secret pending delivery must survive before old Hello acknowledgement");
            return;
        }

        var main = new MainWindow(store, restartedConfig, broker, hello)
        { Left = -3000, Top = -3000 };
        main.Show();
        await Settle(400);
        var panel = main.FindName("RecoveryRepairPanel") as Border;
        var button = main.FindName("PendingRecoveryRepairButton") as Button;
        if (panel is null || button is null || panel.Visibility != Visibility.Visible)
        {
            Check(name, false,
                $"panel={panel?.Visibility.ToString() ?? "missing"} button={button is not null}",
                "restart must expose a direct Windows Hello repair action");
            Teardown(main);
            main.Close();
            await Settle();
            return;
        }

        using (var recovery = new RecoveryKeyWindowWatcher(
                   "111111-222222-333333-444444-555555-666666-777777-888888"))
        {
            Click(main, "PendingRecoveryRepairButton");
            await Settle(1000);
        }

        var repairedConfig = store.Load();
        var repairedPending = repairedConfig.GetType()
            .GetProperty("PendingRecoveryDeliveryId")?.GetValue(repairedConfig) as string;
        Check(name,
            broker.RecoveryUnlocks == 1
            && broker.PendingRecoveryRepairs == 1
            && broker.LastRecoveryRepairDeliveryId == pendingDeliveryId
            && hello.ReplaceCalls == 1
            && hello.ActiveCredential == "replacement"
            && repairedPending is null
            && panel.Visibility == Visibility.Collapsed,
            $"recoveryProofs={broker.RecoveryUnlocks} repairs={broker.PendingRecoveryRepairs} " +
            $"delivery='{broker.LastRecoveryRepairDeliveryId}' replacements={hello.ReplaceCalls} " +
            $"active={hello.ActiveCredential} pending='{repairedPending}' panel={panel.Visibility}",
            "the replacement key signs only after recovery proof and the exact pending delivery is cleared");
        Teardown(main);
        main.Close();
        await Settle();
    }

    private static async Task Case32_LostRepairResponseRetriesAfterRestart()
    {
        const string name =
            "32 committed recovery repair survives response loss and restart";
        const string deliveryId = "cccccccccccccccccccccccccccccccc";
        var dir = Path.Combine(_dir, "case32");
        Directory.CreateDirectory(dir);
        var store = new ConfigStore(dir);
        store.Save(new VaultConfig
        {
            VhdPath = Path.Combine(dir, "vault.vhdx"),
            PendingRecoveryDeliveryId = deliveryId,
        });
        var broker = new FakeBroker
        {
            DisconnectAfterPendingRecoveryRepairOnce = true,
        };
        var hello = new FakeHello();
        var first = new MainWindow(store, store.Load(), broker, hello)
        { Left = -3000, Top = -3000 };
        first.Show();
        await Settle(300);

        using (var recovery = new RecoveryKeyWindowWatcher(
                   "111111-222222-333333-444444-555555-666666-777777-888888"))
        {
            Click(first, "PendingRecoveryRepairButton");
            await Settle(1000);
        }

        var afterLostResponse = store.Load();
        var remainedRecoverable = broker.PendingRecoveryRepairs == 1
            && hello.PendingCredential == "replacement"
            && hello.ActiveCredential == "original"
            && afterLostResponse.PendingRecoveryDeliveryId == deliveryId;
        Teardown(first);
        first.Close();
        await Settle();

        var second = new MainWindow(store, store.Load(), broker, hello)
        { Left = -3000, Top = -3000 };
        second.Show();
        await Settle(300);
        using (var recovery = new RecoveryKeyWindowWatcher(
                   "111111-222222-333333-444444-555555-666666-777777-888888"))
        {
            Click(second, "PendingRecoveryRepairButton");
            await Settle(1000);
        }

        var repaired = store.Load();
        var panel = second.FindName("RecoveryRepairPanel") as Border;
        Check(name,
            remainedRecoverable
            && broker.PendingRecoveryRepairs == 2
            && broker.LastRecoveryRepairDeliveryId == deliveryId
            && hello.ReplaceCalls == 1
            && hello.ActiveCredential == "replacement"
            && hello.PendingCredential is null
            && repaired.PendingRecoveryDeliveryId is null
            && panel?.Visibility == Visibility.Collapsed,
            $"recoverable={remainedRecoverable} repairs={broker.PendingRecoveryRepairs} " +
            $"delivery='{broker.LastRecoveryRepairDeliveryId}' replacements={hello.ReplaceCalls} " +
            $"active={hello.ActiveCredential} pendingHello='{hello.PendingCredential}' " +
            $"pendingDelivery='{repaired.PendingRecoveryDeliveryId}' panel={panel?.Visibility}",
            "the same pending Hello slot and delivery retry idempotently after a lost broker response");
        Teardown(second);
        second.Close();
        await Settle();
    }

    private static async Task Case33_AcknowledgedVaultRequiresExistingRecoveryProof()
    {
        const string name =
            "33 acknowledged vault never claims a newly selected recovery file";
        var dir = Path.Combine(_dir, "case33");
        Directory.CreateDirectory(dir);
        var store = new ConfigStore(dir);
        var selectedNewVault = Path.Combine(dir, $"new-{Guid.NewGuid():N}.vhdx");
        var authoritativeVault = Path.Combine(dir, "already-created.vhdx");
        var misleadingKeyPath = Path.Combine(dir, $"not-created-{Guid.NewGuid():N}.txt");
        File.WriteAllText(authoritativeVault, "stand-in for the broker's existing vault");
        var broker = new FakeBroker
        {
            AlreadyAcknowledgedVaultPath = authoritativeVault,
        };
        var window = new WizardWindow(store, new VaultConfig(), broker,
            new FakeHello(), new FakeInstaller())
        {
            Left = -3000,
            Top = -3000,
        };
        window.Show();
        await Settle();

        Set(window, "PathBox", selectedNewVault);
        Click(window, "NextButton"); await Settle();
        Click(window, "NextButton"); await Settle();
        SetPrivate(window, "_keyPath", misleadingKeyPath);
        Invoke(window, "UpdateKeyGate");
        Click(window, "NextButton"); await Settle();
        Click(window, "NextButton"); await Settle(900);

        var panel = Get<Border>(window, "AcknowledgedRecoveryPanel");
        var progress = Get<TextBlock>(window, "ProgressText").Text;
        var noFalseClaim = panel.Visibility == Visibility.Visible
            && Get<TextBlock>(window, "DoneText").Visibility == Visibility.Collapsed
            && !File.Exists(misleadingKeyPath)
            && progress.Contains("did not generate or write a recovery key", StringComparison.OrdinalIgnoreCase)
            && !Get<Button>(window, "NextButton").IsEnabled;

        SetPw(window, "AcknowledgedRecoveryBox",
            "111111-222222-333333-444444-555555-666666-777777-888888");
        Click(window, "NextButton");
        await Settle(900);

        var done = Get<TextBlock>(window, "DoneText");
        var configured = store.Load();
        Check(name,
            noFalseClaim
            && broker.PhysicalCreates == 0
            && broker.RecoveryUnlocks == 1
            && broker.BrokerLocks == 1
            && configured.VhdPath == authoritativeVault
            && done.Visibility == Visibility.Visible
            && done.Text.Contains("No recovery key was written", StringComparison.Ordinal)
            && !done.Text.Contains(misleadingKeyPath, StringComparison.OrdinalIgnoreCase),
            $"guard={noFalseClaim} physical={broker.PhysicalCreates} " +
            $"proofs={broker.RecoveryUnlocks} locks={broker.BrokerLocks} " +
            $"configured='{configured.VhdPath}' done='{done.Text}'",
            "setup proves the existing recovery key and never claims that an empty new path was saved");
        window.Close();
        await Settle();
    }

    private static async Task Case34_CloseWaitsForRecoveryProofLockVerification()
    {
        const string name =
            "34 setup cannot close between recovery proof and verified lock";
        var dir = Path.Combine(_dir, "case34");
        Directory.CreateDirectory(dir);
        var store = new ConfigStore(dir);
        var authoritativeVault = Path.Combine(dir, "already-created.vhdx");
        File.WriteAllText(authoritativeVault, "stand-in for the broker's existing vault");
        var lockEntered = new TaskCompletionSource<bool>(
            TaskCreationOptions.RunContinuationsAsynchronously);
        var lockGate = new TaskCompletionSource<bool>(
            TaskCreationOptions.RunContinuationsAsynchronously);
        var broker = new FakeBroker
        {
            AlreadyAcknowledgedVaultPath = authoritativeVault,
            LockEntered = lockEntered,
            LockGate = lockGate,
        };
        var window = new WizardWindow(store, new VaultConfig(), broker,
            new FakeHello(), new FakeInstaller())
        {
            Left = -3000,
            Top = -3000,
        };
        window.Show();
        await Settle();

        Set(window, "PathBox", Path.Combine(dir, "selected-new.vhdx"));
        Click(window, "NextButton"); await Settle();
        Click(window, "NextButton"); await Settle();
        SetPrivate(window, "_keyPath", Path.Combine(dir, "unused-recovery.txt"));
        Invoke(window, "UpdateKeyGate");
        Click(window, "NextButton"); await Settle();
        Click(window, "NextButton"); await Settle(500);

        SetPw(window, "AcknowledgedRecoveryBox",
            "111111-222222-333333-444444-555555-666666-777777-888888");
        Click(window, "NextButton");
        await lockEntered.Task.WaitAsync(TimeSpan.FromSeconds(2));

        window.Close();
        await Settle();
        var closeWasBlocked = window.IsVisible
            && Get<TextBlock>(window, "ProgressText").Text.Contains(
                "still being safely locked", StringComparison.OrdinalIgnoreCase);

        lockGate.TrySetResult(true);
        await Settle(900);
        var done = Get<TextBlock>(window, "DoneText");
        var completedAfterVerifiedLock = broker.BrokerLocks == 1
            && broker.Status.State == VaultState.Locked
            && done.Visibility == Visibility.Visible
            && store.Load().VhdPath == authoritativeVault;

        Check(name,
            closeWasBlocked && completedAfterVerifiedLock,
            $"blocked={closeWasBlocked} locks={broker.BrokerLocks} " +
            $"state={broker.Status.State} visible={window.IsVisible} done={done.Visibility}",
            "the wizard remains open until the broker reports the recovery-opened vault as locked");
        window.Close();
        await Settle();
    }

    private static async Task Case35_LostRecoveryProofResponseStillLocksBeforeRetry()
    {
        const string name =
            "35 lost recovery-proof response locks before setup permits retry";
        var dir = Path.Combine(_dir, "case35");
        Directory.CreateDirectory(dir);
        var store = new ConfigStore(dir);
        var authoritativeVault = Path.Combine(dir, "already-created.vhdx");
        File.WriteAllText(authoritativeVault, "stand-in for the broker's existing vault");
        var broker = new FakeBroker
        {
            AlreadyAcknowledgedVaultPath = authoritativeVault,
            DisconnectAfterRecoveryUnlockOnce = true,
        };
        var window = new WizardWindow(store, new VaultConfig(), broker,
            new FakeHello(), new FakeInstaller())
        {
            Left = -3000,
            Top = -3000,
        };
        window.Show();
        await Settle();

        Set(window, "PathBox", Path.Combine(dir, "selected-new.vhdx"));
        Click(window, "NextButton"); await Settle();
        Click(window, "NextButton"); await Settle();
        SetPrivate(window, "_keyPath", Path.Combine(dir, "unused-recovery.txt"));
        Invoke(window, "UpdateKeyGate");
        Click(window, "NextButton"); await Settle();
        Click(window, "NextButton"); await Settle(500);
        SetPw(window, "AcknowledgedRecoveryBox",
            "111111-222222-333333-444444-555555-666666-777777-888888");
        Click(window, "NextButton");
        await Settle(900);

        var progress = Get<TextBlock>(window, "ProgressText").Text;
        var safelyRetryable = broker.RecoveryUnlocks == 1
            && broker.BrokerLocks == 1
            && broker.Status.State == VaultState.Locked
            && progress.Contains("could not prove", StringComparison.OrdinalIgnoreCase)
            && Get<Button>(window, "NextButton").IsEnabled;
        Check(name,
            safelyRetryable,
            $"proofs={broker.RecoveryUnlocks} locks={broker.BrokerLocks} " +
            $"state={broker.Status.State} next={Get<Button>(window, "NextButton").IsEnabled} " +
            $"progress='{progress}'",
            "a response-loss ambiguity is resolved by a verified broker lock before setup offers retry or close");
        window.Close();
        await Settle();
    }

    private static Task Case36_NewRecoveryDialogAcceptsUnusedDestination()
    {
        const string name = "36 recovery Save dialog accepts a new filename";
        var factory = typeof(WizardWindow).GetMethod(
            "CreateRecoveryKeySaveDialog",
            System.Reflection.BindingFlags.NonPublic | System.Reflection.BindingFlags.Static)
            ?? throw new InvalidOperationException("recovery Save-dialog factory not found");
        var dialog = (Microsoft.Win32.SaveFileDialog?)factory.Invoke(null, null)
            ?? throw new InvalidOperationException("recovery Save-dialog factory returned null");

        Check(name,
            !dialog.CreateTestFile,
            $"createTestFile={dialog.CreateTestFile}",
            "the picker must not pre-create the destination because VaultDrop reserves it later with its final ACL");
        return Task.CompletedTask;
    }

    private static async Task Case37_ControlledFolderAccessPointsToSafeRetry()
    {
        const string name = "37 Controlled Folder Access points to a safe retry";
        var (store, _, _, _) = NewEnv("case37");
        var dir = Path.Combine(_dir, "case37");
        var target = Path.Combine(dir, $"created-{Guid.NewGuid():N}.vhdx");
        var keyPath = Path.Combine(
            Environment.GetFolderPath(Environment.SpecialFolder.MyDocuments),
            "VaultDrop-recovery-key.txt");
        var broker = new FakeBroker();
        var hello = new FakeHello();
        var window = new WizardWindow(store, new VaultConfig(), broker, hello,
            new FakeInstaller(), _ => throw new FileNotFoundException(
                $"Could not find file '{keyPath}'.", keyPath))
        {
            Left = -3000,
            Top = -3000,
        };
        window.Show();
        await Settle();

        Set(window, "PathBox", target);
        Click(window, "NextButton"); await Settle();
        Click(window, "NextButton"); await Settle();
        SetPrivate(window, "_keyPath", keyPath);
        Set(window, "KeyPathBox", keyPath);
        Invoke(window, "UpdateKeyGate");
        Click(window, "NextButton"); await Settle();
        Click(window, "NextButton"); await Settle(400);

        var progress = Get<TextBlock>(window, "ProgressText").Text;
        var back = Get<Button>(window, "BackButton");
        Check(name,
            progress.Contains("Controlled Folder Access", StringComparison.OrdinalIgnoreCase)
            && progress.Contains("Keep ransomware protection enabled", StringComparison.OrdinalIgnoreCase)
            && progress.Contains("VaultDrop-Recovery", StringComparison.OrdinalIgnoreCase)
            && back.Visibility == Visibility.Visible
            && back.IsEnabled
            && broker.CreateCompletions == 0
            && hello.SignCalls == 0
            && !File.Exists(target),
            $"progress='{progress}' back={back.Visibility}/{back.IsEnabled} " +
            $"createCalls={broker.CreateCompletions} signCalls={hello.SignCalls} " +
            $"vaultExists={File.Exists(target)}",
            "a protected-folder refusal is explained before Hello and offers an alternate NTFS location without weakening ransomware protection");
        window.Close();
        await Settle();
    }

    private static Task Case38_SetupLaunchUsesTrustedWindowsPowerShell()
    {
        const string name = "38 setup launch elevates trusted Windows PowerShell";
        var stagingDirectory = Path.Combine(_dir, "case38", "verified-stage");
        var setupPath = Path.Combine(stagingDirectory, "VaultDrop.Setup.exe");
        var start = BrokerInstaller.CreateSetupStartInfo(
            setupPath,
            new string('A', 64),
            "S-1-5-21-1000",
            Path.Combine(_dir, "case38", "vault.vhdx"),
            [1, 2, 3]);
        var systemDirectory = Environment.GetFolderPath(Environment.SpecialFolder.System);
        var trustedPowerShell = Path.Combine(
            systemDirectory, "WindowsPowerShell", "v1.0", "powershell.exe");

        Check(name,
            string.Equals(start.FileName, trustedPowerShell, StringComparison.OrdinalIgnoreCase)
            && string.Equals(start.WorkingDirectory, systemDirectory, StringComparison.OrdinalIgnoreCase)
            && start.UseShellExecute
            && string.Equals(start.Verb, "runas", StringComparison.OrdinalIgnoreCase)
            && !string.Equals(start.FileName, setupPath, StringComparison.OrdinalIgnoreCase)
            && start.ArgumentList.Contains("-EncodedCommand"),
            $"fileName='{start.FileName}' workingDirectory='{start.WorkingDirectory}' " +
            $"shell={start.UseShellExecute} verb='{start.Verb}' args='{string.Join(' ', start.ArgumentList)}'",
            "UAC resolves a trusted System32 executable while VaultDrop keeps the private Setup directory pinned");
        return Task.CompletedTask;
    }

    private static Task Case39_SetupLaunchFailureReportsNativeCode()
    {
        const string name = "39 setup launch failure reports the native Windows error";
        var message = BrokerInstaller.FormatSetupLaunchFailure(
            new System.ComponentModel.Win32Exception(5));

        Check(name,
            message.Contains("Windows error 5", StringComparison.Ordinal)
            && message.Contains("Access is denied", StringComparison.OrdinalIgnoreCase),
            $"message='{message}'",
            "a pre-UAC failure must expose enough native evidence to diagnose without weakening setup security");
        return Task.CompletedTask;
    }

    private static Task Case40_ElevatedLauncherReverifiesPinnedSetup()
    {
        const string name = "40 elevated launcher re-verifies pinned Setup before execution";
        var stagingDirectory = Path.Combine(_dir, "case40", "verified stage");
        var setupPath = Path.Combine(stagingDirectory, "VaultDrop.Setup.exe");
        var vaultPath = Path.Combine(_dir, "case40", "vault with spaces.vhdx");
        var start = BrokerInstaller.CreateSetupStartInfo(
            setupPath,
            new string('B', 64),
            "S-1-5-21-1000",
            vaultPath,
            [1, 2, 3]);
        var encodedIndex = start.ArgumentList.IndexOf("-EncodedCommand");
        var script = encodedIndex >= 0 && encodedIndex + 1 < start.ArgumentList.Count
            ? System.Text.Encoding.Unicode.GetString(
                Convert.FromBase64String(start.ArgumentList[encodedIndex + 1]))
            : string.Empty;

        Check(name,
            script.Contains("SHA256", StringComparison.Ordinal)
            && script.Contains("[IO.FileShare]::Read", StringComparison.Ordinal)
            && script.Contains("$psi.UseShellExecute=$false", StringComparison.Ordinal)
            && script.Contains("$child.WaitForExit()", StringComparison.Ordinal)
            && script.Contains("$child.ExitCode", StringComparison.Ordinal)
            && !script.Contains(setupPath, StringComparison.OrdinalIgnoreCase)
            && !script.Contains(vaultPath, StringComparison.OrdinalIgnoreCase),
            $"script='{script}'",
            "the elevated process independently checks the locked payload, passes dynamic values as encoded data, waits, and returns Setup's exit code");
        return Task.CompletedTask;
    }

    // ---- helpers ----------------------------------------------------------

    /// <summary>
    /// Lets a test window close without taking the harness with it. The real
    /// close path calls Application.Shutdown, and it also owns a tray icon that
    /// would otherwise linger in the notification area.
    /// </summary>
    private static void Teardown(MainWindow main)
    {
        SetPrivate(main, "_exiting", true);
        var tray = main.GetType()
            .GetField("_tray", System.Reflection.BindingFlags.NonPublic | System.Reflection.BindingFlags.Instance)
            ?.GetValue(main) as System.Windows.Forms.NotifyIcon;
        if (tray is not null) { tray.Visible = false; tray.Dispose(); }
    }

    private static T Get<T>(Window w, string name) where T : FrameworkElement
        => (T?)w.FindName(name) ?? throw new InvalidOperationException($"control '{name}' not found");

    private static void Set(Window w, string name, string value) => Get<TextBox>(w, name).Text = value;
    private static void SetPw(Window w, string name, string value) => Get<PasswordBox>(w, name).Password = value;

    private static void Click(Window w, string name)
        => Get<Button>(w, name).RaiseEvent(new RoutedEventArgs(System.Windows.Controls.Primitives.ButtonBase.ClickEvent));

    private static void SetPrivate(object target, string field, object? value)
        => (target.GetType().GetField(field,
                System.Reflection.BindingFlags.NonPublic | System.Reflection.BindingFlags.Instance)
            ?? throw new InvalidOperationException($"field '{field}' not found"))
           .SetValue(target, value);

    private static T GetPrivate<T>(object target, string field) where T : class =>
        (T?)target.GetType().GetField(field,
            System.Reflection.BindingFlags.NonPublic | System.Reflection.BindingFlags.Instance)?.GetValue(target)
        ?? throw new InvalidOperationException($"field '{field}' was null or not a {typeof(T).Name}");

    private static void Invoke(object target, string method)
        => (target.GetType().GetMethod(method,
                System.Reflection.BindingFlags.NonPublic | System.Reflection.BindingFlags.Instance)
            ?? throw new InvalidOperationException($"method '{method}' not found"))
           .Invoke(target, null);

    private static void Invoke(object target, string method, params object[] args)
        => (target.GetType().GetMethod(method,
                System.Reflection.BindingFlags.NonPublic | System.Reflection.BindingFlags.Instance)
            ?? throw new InvalidOperationException($"method '{method}' not found"))
           .Invoke(target, args);

    private static async Task InvokeAsync(object target, string method)
    {
        var result = (target.GetType().GetMethod(method,
                          System.Reflection.BindingFlags.NonPublic | System.Reflection.BindingFlags.Instance)
                      ?? throw new InvalidOperationException($"method '{method}' not found"))
            .Invoke(target, null);
        await (result as Task
               ?? throw new InvalidOperationException($"method '{method}' did not return a Task"));
    }

    private static T GetPrivateValue<T>(object target, string field) where T : struct =>
        (T?)(target.GetType().GetField(field,
                System.Reflection.BindingFlags.NonPublic | System.Reflection.BindingFlags.Instance)
            ?? throw new InvalidOperationException($"field '{field}' not found"))
        .GetValue(target)
        ?? throw new InvalidOperationException($"field '{field}' was null or not a {typeof(T).Name}");
}
