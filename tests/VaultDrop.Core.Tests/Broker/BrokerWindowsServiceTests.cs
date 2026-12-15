using System.ServiceProcess;
using VaultDrop.Broker;

namespace VaultDrop.Core.Tests.Broker;

public sealed class BrokerWindowsServiceTests
{
    private sealed class TestService(Func<string, Task> safetyLock, Action<string> log) :
        BrokerWindowsService(safetyLock, log)
    {
        public bool RaisePowerEvent(PowerBroadcastStatus status) => OnPowerEvent(status);
    }

    [Fact]
    public void SuspendEvents_LockBeforeTheServiceAcknowledgesPowerDown()
    {
        var reasons = new List<string>();
        var log = new List<string>();
        using var service = new TestService(reason =>
        {
            reasons.Add(reason);
            return Task.CompletedTask;
        }, log.Add);

        Assert.True(service.CanHandlePowerEvent);
        Assert.True(service.RaisePowerEvent(PowerBroadcastStatus.QuerySuspend));
        Assert.True(service.RaisePowerEvent(PowerBroadcastStatus.Suspend));
        Assert.Equal(["Windows query suspend", "Windows suspend"], reasons);
        Assert.Equal(2, log.Count);
    }

    [Fact]
    public void NonSuspendPowerEvents_DoNotLockTheVault()
    {
        var lockCount = 0;
        var log = new List<string>();
        using var service = new TestService(_ =>
        {
            lockCount++;
            return Task.CompletedTask;
        }, log.Add);

        service.RaisePowerEvent(PowerBroadcastStatus.PowerStatusChange);

        Assert.Equal(0, lockCount);
        Assert.Empty(log);
    }

    [Fact]
    public void QuerySuspend_WhenLockFails_VetoesSuspendAndKeepsTheServiceAvailableForRetry()
    {
        var log = new List<string>();
        using var service = new TestService(
            _ => Task.FromException(new IOException("injected lock failure")), log.Add);

        var accepted = service.RaisePowerEvent(PowerBroadcastStatus.QuerySuspend);

        Assert.False(accepted);
        Assert.Single(log);
        Assert.Contains("Safety-event lock failed", log[0], StringComparison.Ordinal);
    }
}
