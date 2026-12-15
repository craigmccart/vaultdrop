using VaultDrop.Core.Broker;

namespace VaultDrop.Core.Tests.Broker;

public sealed class BrokerUnlockLeaseTests
{
    private sealed class ManualTimeProvider : TimeProvider
    {
        private long _timestamp;
        private DateTimeOffset _utcNow = new(2026, 8, 30, 23, 0, 0, TimeSpan.Zero);
        public override long TimestampFrequency => TimeSpan.TicksPerSecond;
        public override long GetTimestamp() => _timestamp;
        public override DateTimeOffset GetUtcNow() => _utcNow;
        public void Advance(TimeSpan amount)
        {
            _timestamp += amount.Ticks;
            _utcNow += amount;
        }
        public void RollWallClockBack(TimeSpan amount) => _utcNow -= amount;
    }

    [Fact]
    public void HeartbeatsCannotKeepAnUnlockAlivePastTheAbsoluteLimit()
    {
        var clock = new ManualTimeProvider();
        var lease = new BrokerUnlockLease(TimeSpan.FromSeconds(30), TimeSpan.FromMinutes(60), clock);
        lease.Opened();

        clock.Advance(TimeSpan.FromMinutes(59) + TimeSpan.FromSeconds(50));
        lease.Heartbeat();

        clock.Advance(TimeSpan.FromSeconds(9));
        Assert.False(lease.ShouldLock());
        clock.Advance(TimeSpan.FromSeconds(1));
        Assert.True(lease.ShouldLock());
    }

    [Fact]
    public void MissingHeartbeatExpiresAnOpenLease()
    {
        var clock = new ManualTimeProvider();
        var lease = new BrokerUnlockLease(TimeSpan.FromSeconds(30), TimeSpan.FromMinutes(60), clock);
        lease.Opened();

        clock.Advance(TimeSpan.FromSeconds(30));
        Assert.False(lease.ShouldLock());
        clock.Advance(TimeSpan.FromSeconds(1));
        Assert.True(lease.ShouldLock());
    }

    [Fact]
    public void HeartbeatBeforeHelloUnlockDoesNotCreateALease()
    {
        var clock = new ManualTimeProvider();
        var lease = new BrokerUnlockLease(TimeSpan.FromSeconds(30), TimeSpan.FromMinutes(60), clock);

        lease.Heartbeat();

        Assert.False(lease.IsOpen);
        clock.Advance(TimeSpan.FromHours(2));
        Assert.False(lease.ShouldLock());
    }

    [Fact]
    public void ClosingLeaseMakesLaterHeartbeatsIneffective()
    {
        var clock = new ManualTimeProvider();
        var lease = new BrokerUnlockLease(TimeSpan.FromSeconds(30), TimeSpan.FromMinutes(60), clock);
        lease.Opened();
        lease.Closed();
        clock.Advance(TimeSpan.FromSeconds(1));
        lease.Heartbeat();

        Assert.False(lease.IsOpen);
    }

    [Fact]
    public void WallClockRollback_CannotExtendTheAbsoluteLease()
    {
        var clock = new ManualTimeProvider();
        var lease = new BrokerUnlockLease(TimeSpan.FromSeconds(30), TimeSpan.FromMinutes(60), clock);
        lease.Opened();
        clock.Advance(TimeSpan.FromMinutes(59));
        lease.Heartbeat();
        clock.RollWallClockBack(TimeSpan.FromDays(30));

        clock.Advance(TimeSpan.FromMinutes(1));

        Assert.True(lease.ShouldLock());
    }

    [Fact]
    public void FailedSafetyLock_ForcesRetriesThatHeartbeatsCannotPostpone()
    {
        var clock = new ManualTimeProvider();
        var lease = new BrokerUnlockLease(TimeSpan.FromSeconds(30), TimeSpan.FromMinutes(60), clock);
        lease.Opened();

        lease.RequireLock();
        lease.Heartbeat();

        Assert.True(lease.ShouldLock());
        lease.Closed();
        Assert.False(lease.ShouldLock());
    }

    [Fact]
    public void LateOpenedCallbackCannotClearARequiredSafetyRetry()
    {
        var clock = new ManualTimeProvider();
        var lease = new BrokerUnlockLease(TimeSpan.FromSeconds(30), TimeSpan.FromMinutes(60), clock);

        lease.RequireLock();
        lease.Opened();
        lease.Heartbeat();

        Assert.True(lease.ShouldLock());
    }
}
