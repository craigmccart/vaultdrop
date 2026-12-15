namespace VaultDrop.Core.Locking;

/// <summary>
/// Pure auto-lock logic. The UI's timer calls ShouldLock on a cadence and
/// Pokes on any activity; keeping this clock-injected makes it testable.
/// </summary>
public sealed class LockCountdown(TimeSpan timeout, DateTime nowUtc)
{
    private DateTime _lastActivityUtc = nowUtc;

    public void Poke(DateTime nowUtc) => _lastActivityUtc = nowUtc;

    public TimeSpan Remaining(DateTime nowUtc) =>
        TimeSpan.FromTicks(Math.Clamp((timeout - (nowUtc - _lastActivityUtc)).Ticks, 0, timeout.Ticks));

    public bool ShouldLock(DateTime nowUtc) => nowUtc - _lastActivityUtc >= timeout;
}
