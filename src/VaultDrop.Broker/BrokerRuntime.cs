using System.Security.Cryptography;
using VaultDrop.Core.Broker;
using VaultDrop.Core.Engine;

namespace VaultDrop.Broker;

internal sealed class BrokerRuntime : IAsyncDisposable
{
    private static readonly TimeSpan SafetyLockTimeout = TimeSpan.FromSeconds(15);
    private readonly BrokerCoordinator _coordinator;
    private readonly BrokerPipeServer _server;
    private readonly CancellationTokenSource _stop = new();
    private readonly CancellationTokenSource _shutdown = new();
    private readonly SemaphoreSlim _disposeGate = new(1, 1);
    private readonly BrokerOperationController _operations = new();
    private readonly ISystemSleepBlocker _sleepBlocker = new SystemSleepBlocker();
    private readonly BrokerUnlockLease _lease = new(TimeSpan.FromSeconds(30), TimeSpan.FromMinutes(60));
    private Task? _serverTask;
    private Task? _watchdogTask;
    private CancellationTokenSource? _serverStop;
    private CancellationTokenSource? _watchdogStop;
    private int _shutdownBarrierHeld;
    private bool _disposed;

    private BrokerRuntime(BrokerCoordinator coordinator, string ownerSid)
    {
        _coordinator = coordinator;
        var dispatcher = new BrokerRequestDispatcher(coordinator,
            () => _lease.Heartbeat(),
            VaultOpened,
            VaultClosed,
            () => _operations.CurrentToken,
            RecoverUnsafeOperationAsync,
            LockForClientRequestAsync);
        _server = new BrokerPipeServer(ownerSid, dispatcher);
    }

    public static BrokerRuntime CreateDefault()
    {
        var store = new BrokerSettingsFileStore(BrokerPaths.SettingsPath);
        var settings = store.Load();
        var engine = new VaultEngine(new ProcessRunner());
        var vaultPlatform = new VaultBrokerPlatform(() => VaultPathIdentity.Resolve(
            settings.VhdPath, settings.VolumeGuidPath, settings.VolumeRelativePath), engine);
        var protector = new TpmSecretProtector();
        var platform = new SecurityStatusVaultPlatform(
            vaultPlatform,
            () => ReadStoredProtection(store, protector),
            new WindowsVolumeEncryptionDetector(new ProcessRunner()));
        var coordinator = new BrokerCoordinator(store, protector, platform);
        return new BrokerRuntime(coordinator, settings.OwnerSid);
    }

    private static MachineSecretProtectionProvider? ReadStoredProtection(
        IBrokerSettingsStore store, TpmSecretProtector protector)
    {
        var stored = store.Load().WrappedSecretBase64;
        if (string.IsNullOrWhiteSpace(stored)) return null;
        byte[] wrapped;
        try { wrapped = Convert.FromBase64String(stored); }
        catch (FormatException) { return null; }
        try { return protector.InspectProtection(wrapped); }
        catch (CryptographicException) { return null; }
        finally { CryptographicOperations.ZeroMemory(wrapped); }
    }

    public async Task RunAsync(CancellationToken cancellationToken)
    {
        using var lifetime = CancellationTokenSource.CreateLinkedTokenSource(cancellationToken, _stop.Token);
        await LockUntilVerifiedAsync("startup", lifetime.Token);
        using var serverStop = CancellationTokenSource.CreateLinkedTokenSource(lifetime.Token);
        using var watchdogStop = CancellationTokenSource.CreateLinkedTokenSource(lifetime.Token);
        using var shutdownObserved = CancellationTokenSource.CreateLinkedTokenSource(
            lifetime.Token, _shutdown.Token);
        _serverStop = serverStop;
        _watchdogStop = watchdogStop;
        _serverTask = _shutdown.IsCancellationRequested
            ? Task.CompletedTask
            : _server.RunAsync(serverStop.Token);
        _watchdogTask = WatchdogAsync(watchdogStop.Token);
        // Warm the identity stack as LocalSystem before any client connects.
        // VerifyOwner's WindowsIdentity.GetCurrent runs under client
        // impersonation at Identification level, a token that cannot open
        // files - and in a single-file publish that very call is what lazily
        // loads System.Security.Claims from the bundle on first use. The
        // loader then fails as FileNotFound and every request dies. Field
        // bug; do not remove.
        _ = System.Security.Principal.WindowsIdentity.GetCurrent().User?.Value;
        _ = new System.Security.Claims.ClaimsPrincipal();

        BrokerLog.Write("Broker started.");
        try
        {
            await AwaitWorkersAsync(_serverTask, _watchdogTask,
                shutdownObserved.Token, () =>
                {
                    serverStop.Cancel();
                    watchdogStop.Cancel();
                });
        }
        catch (Exception ex) when (!lifetime.IsCancellationRequested)
        {
            BrokerLog.Write($"Broker worker failed; locking before restart: {ex.GetType().Name}");
            EnterSafetyQuarantine();
            await LockUntilVerifiedAsync("worker failure", lifetime.Token);
            throw;
        }
        finally
        {
            Interlocked.CompareExchange(ref _serverStop, null, serverStop);
            Interlocked.CompareExchange(ref _watchdogStop, null, watchdogStop);
        }
    }

    internal static async Task AwaitWorkersAsync(Task pipeServer, Task watchdog,
        CancellationToken shutdownRequested, Action cancelWorkers)
    {
        var completed = await Task.WhenAny(pipeServer, watchdog);
        if (shutdownRequested.IsCancellationRequested)
        {
            await Task.WhenAll(pipeServer, watchdog);
            return;
        }

        var workerName = ReferenceEquals(completed, pipeServer)
            ? "pipe server"
            : "unlock watchdog";
        var sibling = ReferenceEquals(completed, pipeServer) ? watchdog : pipeServer;
        cancelWorkers();
        ObserveLaterFault(sibling);
        if (completed.IsFaulted)
            throw new InvalidOperationException(
                $"The broker {workerName} failed unexpectedly.",
                completed.Exception?.GetBaseException());
        throw new InvalidOperationException(
            $"The broker {workerName} stopped unexpectedly.");
    }

    private static void ObserveLaterFault(Task task)
    {
        _ = task.ContinueWith(completed => _ = completed.Exception,
            CancellationToken.None,
            TaskContinuationOptions.ExecuteSynchronously | TaskContinuationOptions.OnlyOnFaulted,
            TaskScheduler.Default);
    }

    private Task LockUntilVerifiedAsync(string reason, CancellationToken cancellationToken,
        Action? retryHeartbeat = null) =>
        RetryUntilVerifiedAsync(reason,
            () => LockForSafetyEventAsync(reason, cancellationToken),
            TimeSpan.FromSeconds(5), cancellationToken, BrokerLog.Write, retryHeartbeat);

    internal static async Task RetryUntilVerifiedAsync(string reason,
        Func<Task> lockAndVerify, TimeSpan retryDelay,
        CancellationToken cancellationToken, Action<string> log,
        Action? retryHeartbeat = null)
    {
        ArgumentNullException.ThrowIfNull(log);
        while (true)
        {
            try
            {
                await lockAndVerify();
                return;
            }
            catch (OperationCanceledException) when (cancellationToken.IsCancellationRequested)
            {
                throw;
            }
            catch (Exception ex)
            {
                log($"{reason} safety lock failed; quarantined retry: {ex.GetType().Name}");
                try { retryHeartbeat?.Invoke(); }
                catch (Exception callbackError)
                {
                    log($"{reason} retry heartbeat failed: {callbackError.GetType().Name}");
                }
                await Task.Delay(retryDelay, cancellationToken);
            }
        }
    }

    private async Task WatchdogAsync(CancellationToken cancellationToken)
    {
        using var timer = new PeriodicTimer(TimeSpan.FromSeconds(5));
        try
        {
            while (await timer.WaitForNextTickAsync(cancellationToken))
            {
                if (!_lease.ShouldLock()) continue;
                try
                {
                    await LockForSafetyEventAsync("watchdog", cancellationToken);
                    BrokerLog.Write("Locked after the broker unlock lease expired.");
                }
                catch (Exception ex)
                {
                    BrokerLog.Write($"Watchdog lock failed; broker remains quarantined: {ex.GetType().Name}");
                }
            }
        }
        catch (OperationCanceledException) when (cancellationToken.IsCancellationRequested) { }
    }

    public async Task<VaultStatus> LockForSafetyEventAsync(string reason,
        CancellationToken cancellationToken = default)
    {
        using var timeout = CancellationTokenSource.CreateLinkedTokenSource(cancellationToken);
        timeout.CancelAfter(SafetyLockTimeout);
        try { return await LockAndVerifyAsync(reason, timeout.Token); }
        catch
        {
            EnterSafetyQuarantine();
            throw;
        }
    }

    private Task<VaultStatus> LockForClientRequestAsync(CancellationToken cancellationToken) =>
        LockForSafetyEventAsync("client request", cancellationToken);

    private void EnterSafetyQuarantine()
    {
        _lease.RequireLock();
        try { _sleepBlocker.HoldWhileVaultIsOpen(); }
        catch (Exception ex)
        {
            BrokerLog.Write($"Automatic-sleep quarantine safeguard failed: {ex.GetType().Name}: {ex.Message}");
        }
    }

    private async Task RecoverUnsafeOperationAsync()
    {
        _lease.Opened();
        try { _sleepBlocker.HoldWhileVaultIsOpen(); }
        catch (Exception ex)
        {
            BrokerLog.Write($"Automatic-sleep safeguard failed: {ex.GetType().Name}: {ex.Message}");
        }
        try
        {
            await LockForSafetyEventAsync("failed broker operation", _stop.Token);
            BrokerLog.Write("Fail-locked after an open-capable broker request failed.");
        }
        catch (Exception ex)
        {
            BrokerLog.Write($"Failed-request lock failed: {ex.GetType().Name}");
            throw;
        }
    }

    private async Task<VaultStatus> LockAndVerifyAsync(string reason,
        CancellationToken cancellationToken)
    {
        _operations.BeginSafetyLock();
        var verifiedClosed = false;
        try
        {
            await _coordinator.LockAsync(cancellationToken);
            var status = await _coordinator.GetStatusAsync(cancellationToken);
            if (status.State is VaultState.Unlocked or VaultState.MountedLocked)
                throw new InvalidOperationException($"Vault remained open after {reason} lock.");
            VaultClosed();
            verifiedClosed = true;
            return status;
        }
        finally
        {
            _operations.EndSafetyLock(verifiedClosed);
        }
    }

    private void VaultOpened()
    {
        _sleepBlocker.HoldWhileVaultIsOpen();
        _lease.Opened();
        if (_operations.IsSafetyLockActive) _lease.RequireLock();
    }

    private void VaultClosed()
    {
        _lease.Closed();
        _sleepBlocker.Release();
        _operations.VerifiedVaultClosed();
    }

    public async ValueTask DisposeAsync() => await StopAsync();

    internal async Task StopAsync(Action? retryHeartbeat = null)
    {
        await _disposeGate.WaitAsync();
        try
        {
            if (_disposed) return;
            await QuarantineDrainAndFinalLockAsync(
                () =>
                {
                    if (Interlocked.Exchange(ref _shutdownBarrierHeld, 1) == 0)
                        _operations.BeginSafetyLock();
                },
                () =>
                {
                    CancelWithoutThrow(_shutdown);
                    CancelWithoutThrow(Volatile.Read(ref _serverStop));
                },
                () => ObserveStoppedWorkerAsync(_serverTask, "pipe server"),
                () => LockUntilVerifiedAsync("shutdown", CancellationToken.None,
                    retryHeartbeat));

            CancelWithoutThrow(Volatile.Read(ref _watchdogStop));
            CancelWithoutThrow(_stop);
            await ObserveStoppedWorkerAsync(_serverTask, "pipe server");
            await ObserveStoppedWorkerAsync(_watchdogTask, "unlock watchdog");
            _sleepBlocker.Dispose();
            _operations.Dispose();
            _stop.Dispose();
            _shutdown.Dispose();
            _disposed = true;
            BrokerLog.Write("Broker stopped.");
        }
        finally { _disposeGate.Release(); }
    }

    internal static async Task QuarantineDrainAndFinalLockAsync(
        Action enterShutdownQuarantine,
        Action stopAcceptingRequests,
        Func<Task> drainRequests,
        Func<Task> finalVerifiedLock)
    {
        enterShutdownQuarantine();
        stopAcceptingRequests();
        await drainRequests();
        await finalVerifiedLock();
    }

    internal static void CancelWithoutThrow(CancellationTokenSource? source)
    {
        if (source is null) return;
        try { source.Cancel(); }
        catch (ObjectDisposedException) { }
    }

    private static async Task ObserveStoppedWorkerAsync(Task? task, string workerName)
    {
        if (task is null) return;
        try { await task; }
        catch (OperationCanceledException) { }
        catch (Exception ex)
        {
            BrokerLog.Write($"Stopped {workerName} reported: {ex.GetType().Name}");
        }
    }
}
