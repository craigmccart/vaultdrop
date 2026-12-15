namespace VaultDrop.Core.Broker;

/// <summary>
/// Service-side lifetime for an unlocked vault. Heartbeats keep a healthy UI
/// lease alive briefly, but never extend it beyond the absolute limit.
/// </summary>
internal sealed class BrokerUnlockLease
{
    private readonly TimeSpan _heartbeatTimeout;
    private readonly TimeSpan _absoluteLimit;
    private readonly TimeProvider _timeProvider;
    private readonly object _gate = new();
    private long? _openedAt;
    private long? _lastHeartbeat;
    private bool _lockRequired;

    public BrokerUnlockLease(TimeSpan heartbeatTimeout, TimeSpan absoluteLimit,
        TimeProvider? timeProvider = null)
    {
        if (heartbeatTimeout <= TimeSpan.Zero || absoluteLimit <= heartbeatTimeout)
            throw new ArgumentOutOfRangeException(nameof(heartbeatTimeout));
        _heartbeatTimeout = heartbeatTimeout;
        _absoluteLimit = absoluteLimit;
        _timeProvider = timeProvider ?? TimeProvider.System;
    }

    public bool IsOpen
    {
        get { lock (_gate) return _openedAt.HasValue; }
    }

    public void Opened()
    {
        lock (_gate)
        {
            var now = _timeProvider.GetTimestamp();
            _openedAt = now;
            _lastHeartbeat = now;
        }
    }

    public void RequireLock()
    {
        lock (_gate) _lockRequired = true;
    }

    public void Heartbeat()
    {
        lock (_gate)
        {
            if (_openedAt.HasValue) _lastHeartbeat = _timeProvider.GetTimestamp();
        }
    }

    public bool ShouldLock()
    {
        lock (_gate)
        {
            if (_lockRequired) return true;
            if (!_openedAt.HasValue || !_lastHeartbeat.HasValue) return false;
            var now = _timeProvider.GetTimestamp();
            return _timeProvider.GetElapsedTime(_openedAt.Value, now) >= _absoluteLimit
                || _timeProvider.GetElapsedTime(_lastHeartbeat.Value, now) > _heartbeatTimeout;
        }
    }

    public void Closed()
    {
        lock (_gate)
        {
            _openedAt = null;
            _lastHeartbeat = null;
            _lockRequired = false;
        }
    }
}
