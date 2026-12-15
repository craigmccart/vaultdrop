using System.ServiceProcess;
using VaultDrop.Core.Broker;

namespace VaultDrop.Broker;

internal class BrokerWindowsService : ServiceBase
{
    private readonly Func<string, Task> _safetyLock;
    private readonly Action<string> _log;
    private BrokerRuntime? _runtime;
    private CancellationTokenSource? _stop;
    private Task? _runTask;

    public BrokerWindowsService()
    {
        _safetyLock = reason => _runtime?.LockForSafetyEventAsync(reason)
            ?? Task.FromException(new InvalidOperationException("Broker runtime is not running."));
        _log = BrokerLog.Write;
        ConfigureService();
    }

    internal BrokerWindowsService(Func<string, Task> safetyLock, Action<string> log)
    {
        _safetyLock = safetyLock ?? throw new ArgumentNullException(nameof(safetyLock));
        _log = log ?? throw new ArgumentNullException(nameof(log));
        ConfigureService();
    }

    private void ConfigureService()
    {
        ServiceName = BrokerEndpoint.ServiceName;
        CanStop = true;
        CanShutdown = true;
        CanHandleSessionChangeEvent = true;
        CanHandlePowerEvent = true;
        AutoLog = false;
    }

    protected override void OnStart(string[] args)
    {
        _stop = new CancellationTokenSource();
        try
        {
            _runtime = BrokerRuntime.CreateDefault();
            _runTask = Task.Run(() => _runtime.RunAsync(_stop.Token));
            _ = _runTask.ContinueWith(task =>
            {
                if (!task.IsFaulted) return;
                BrokerLog.Write($"Broker runtime failed: {task.Exception?.GetBaseException().GetType().Name}");
                Environment.Exit(1);
            }, CancellationToken.None, TaskContinuationOptions.ExecuteSynchronously,
                TaskScheduler.Default);
        }
        catch (Exception ex)
        {
            BrokerLog.Write($"Service start failed: {ex.GetType().Name}");
            throw;
        }
    }

    protected override void OnStop() => StopRuntime();
    protected override void OnShutdown() => StopRuntime();

    protected override void OnSessionChange(SessionChangeDescription changeDescription)
    {
        base.OnSessionChange(changeDescription);
        if (changeDescription.Reason is not (SessionChangeReason.SessionLock
            or SessionChangeReason.SessionLogoff
            or SessionChangeReason.ConsoleDisconnect
            or SessionChangeReason.RemoteDisconnect)) return;

        _ = TryLockForSafetyEvent($"Windows session {changeDescription.Reason}");
    }

    protected override bool OnPowerEvent(PowerBroadcastStatus powerStatus)
    {
        var reason = powerStatus switch
        {
            PowerBroadcastStatus.QuerySuspend => "Windows query suspend",
            PowerBroadcastStatus.Suspend => "Windows suspend",
            _ => null
        };

        if (reason is null) return base.OnPowerEvent(powerStatus);
        if (TryLockForSafetyEvent(reason)) return true;

        // Return false where Windows still honours a query veto. The broker
        // stays alive in quarantine so its watchdog can keep retrying the lock;
        // modern Windows can still go straight to Suspend.
        return false;
    }

    private bool TryLockForSafetyEvent(string reason)
    {
        try
        {
            _safetyLock(reason).GetAwaiter().GetResult();
            _log($"Locked after {reason}.");
            return true;
        }
        catch (Exception ex)
        {
            _log($"Safety-event lock failed: {ex.GetType().Name}");
            return false;
        }
    }

    private void StopRuntime()
    {
        if (_runtime is not null)
            _runtime.StopAsync(() => RequestAdditionalTime(30_000)).GetAwaiter().GetResult();
        _stop?.Cancel();
        if (_runTask is not null)
            try { _runTask.GetAwaiter().GetResult(); }
            catch (OperationCanceledException) { }
        _stop?.Dispose();
        _runtime = null;
        _stop = null;
        _runTask = null;
    }
}
