using VaultDrop.Core.Locking;

namespace VaultDrop.Core.Tests;

public class LockCountdownTests
{
    private static readonly DateTime T0 = new(2026, 8, 4, 12, 0, 0, DateTimeKind.Utc);

    [Fact]
    public void DoesNotLockBeforeTimeout()
    {
        var c = new LockCountdown(TimeSpan.FromMinutes(5), T0);
        Assert.False(c.ShouldLock(T0 + TimeSpan.FromMinutes(4.9)));
    }

    [Fact]
    public void LocksAtTimeout()
    {
        var c = new LockCountdown(TimeSpan.FromMinutes(5), T0);
        Assert.True(c.ShouldLock(T0 + TimeSpan.FromMinutes(5)));
    }

    [Fact]
    public void DisplayUsesTheSameDeadlineWithoutExtendingIt()
    {
        var c = new LockCountdown(TimeSpan.FromMinutes(1), T0);
        Assert.Equal(TimeSpan.FromSeconds(15), c.Remaining(T0.AddSeconds(45)));
        Assert.Equal(TimeSpan.Zero, c.Remaining(T0.AddSeconds(61)));
        Assert.True(c.ShouldLock(T0.AddSeconds(61)));
        c.Poke(T0.AddSeconds(65));
        Assert.Equal(TimeSpan.FromSeconds(59), c.Remaining(T0.AddSeconds(66)));
    }

    [Fact]
    public void PokeResetsTheClock()
    {
        var c = new LockCountdown(TimeSpan.FromMinutes(5), T0);
        c.Poke(T0 + TimeSpan.FromMinutes(4));
        Assert.False(c.ShouldLock(T0 + TimeSpan.FromMinutes(8)));
        Assert.True(c.ShouldLock(T0 + TimeSpan.FromMinutes(9)));
    }
}
