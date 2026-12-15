namespace VaultDrop.Broker;

/// <summary>
/// One cancellation epoch for privileged requests. A safety lock cancels the
/// current epoch and keeps future requests cancelled until lock verification
/// succeeds, preventing a new unlock from racing the fail-lock path.
/// </summary>
internal sealed class BrokerOperationController : IDisposable
{
    private readonly object _gate = new();
    private CancellationTokenSource _epoch = new();
    private int _safetyLocks;
    private bool _quarantined;
    private bool _disposed;

    public CancellationToken CurrentToken
    {
        get
        {
            lock (_gate)
            {
                ObjectDisposedException.ThrowIf(_disposed, this);
                return _quarantined ? new CancellationToken(canceled: true) : _epoch.Token;
            }
        }
    }

    public bool IsSafetyLockActive
    {
        get { lock (_gate) return _quarantined; }
    }

    public void BeginSafetyLock()
    {
        lock (_gate)
        {
            ObjectDisposedException.ThrowIf(_disposed, this);
            checked { _safetyLocks++; }
            if (_quarantined) return;
            _quarantined = true;
            _epoch.Cancel();
        }
    }

    public void EndSafetyLock(bool verifiedClosed)
    {
        lock (_gate)
        {
            ObjectDisposedException.ThrowIf(_disposed, this);
            if (_safetyLocks <= 0)
                throw new InvalidOperationException("No safety lock is active.");
            _safetyLocks--;
            if (_safetyLocks == 0 && verifiedClosed) ExitQuarantine();
        }
    }

    public void VerifiedVaultClosed()
    {
        lock (_gate)
        {
            ObjectDisposedException.ThrowIf(_disposed, this);
            if (_safetyLocks == 0) ExitQuarantine();
        }
    }

    private void ExitQuarantine()
    {
        if (!_quarantined) return;
        _quarantined = false;
        var completed = _epoch;
        _epoch = new CancellationTokenSource();
        completed.Dispose();
    }

    public void Dispose()
    {
        lock (_gate)
        {
            if (_disposed) return;
            _disposed = true;
            _epoch.Cancel();
            _epoch.Dispose();
        }
    }
}
