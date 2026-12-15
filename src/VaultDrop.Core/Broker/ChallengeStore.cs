using System.Security.Cryptography;
using System.Text;

namespace VaultDrop.Core.Broker;

public enum BrokerOperation
{
    CreateVault,
    AcknowledgeRecovery,
    EnrolExistingVault,
    UnlockVault,
    ReenrolWindowsHello,
    RepairPendingRecovery,
}

public sealed record BrokerChallenge(
    string Id,
    BrokerOperation Operation,
    DateTimeOffset ExpiresAt,
    string PayloadBase64);

/// <summary>
/// Issues short-lived, operation-bound challenges and consumes them exactly once.
/// A failed or mismatched completion burns the challenge as well as a successful one.
/// </summary>
public sealed class ChallengeStore
{
    private const int NonceBytes = 32;
    private const int MaximumOutstanding = 16;
    private readonly TimeProvider _clock;
    private readonly TimeSpan _lifetime;
    private readonly Dictionary<string, Entry> _entries = new(StringComparer.Ordinal);
    private readonly object _gate = new();

    private sealed record Entry(BrokerOperation Operation, DateTimeOffset ExpiresAt,
        byte[] Payload, CancellationToken OperationEpoch);

    public ChallengeStore(TimeProvider? clock = null, TimeSpan? lifetime = null)
    {
        _clock = clock ?? TimeProvider.System;
        _lifetime = lifetime ?? TimeSpan.FromSeconds(60);
        if (_lifetime <= TimeSpan.Zero || _lifetime > TimeSpan.FromMinutes(5))
            throw new ArgumentOutOfRangeException(nameof(lifetime));
    }

    public BrokerChallenge Issue(BrokerOperation operation,
        CancellationToken operationEpoch = default)
    {
        operationEpoch.ThrowIfCancellationRequested();
        var now = _clock.GetUtcNow();
        var expires = now.Add(_lifetime);
        var id = Guid.NewGuid().ToString("N");
        var nonce = RandomNumberGenerator.GetBytes(NonceBytes);
        var payload = BuildPayload(id, operation, expires, nonce);
        CryptographicOperations.ZeroMemory(nonce);

        lock (_gate)
        {
            RemoveExpired(now);
            if (_entries.Count >= MaximumOutstanding)
            {
                var oldest = _entries.MinBy(pair => pair.Value.ExpiresAt).Key;
                if (_entries.Remove(oldest, out var evicted))
                    CryptographicOperations.ZeroMemory(evicted.Payload);
            }
            _entries.Add(id, new Entry(operation, expires, payload, operationEpoch));
        }

        return new BrokerChallenge(id, operation, expires, Convert.ToBase64String(payload));
    }

    public byte[] Consume(string id, BrokerOperation operation)
    {
        if (string.IsNullOrWhiteSpace(id))
            throw InvalidChallenge();

        Entry? entry;
        lock (_gate)
        {
            if (!_entries.Remove(id, out entry))
                throw InvalidChallenge();
        }

        if (entry.OperationEpoch.IsCancellationRequested)
        {
            CryptographicOperations.ZeroMemory(entry.Payload);
            throw InvalidChallenge();
        }
        if (entry.ExpiresAt < _clock.GetUtcNow())
        {
            CryptographicOperations.ZeroMemory(entry.Payload);
            throw new BrokerSecurityException(BrokerErrorCodes.ExpiredChallenge,
                "That Windows Hello request expired. Try again.");
        }
        if (entry.Operation != operation)
        {
            CryptographicOperations.ZeroMemory(entry.Payload);
            throw InvalidChallenge();
        }

        return entry.Payload;
    }

    private void RemoveExpired(DateTimeOffset now)
    {
        foreach (var pair in _entries.Where(pair => pair.Value.ExpiresAt < now).ToArray())
        {
            if (_entries.Remove(pair.Key, out var removed))
                CryptographicOperations.ZeroMemory(removed.Payload);
        }
    }

    private static byte[] BuildPayload(string id, BrokerOperation operation, DateTimeOffset expires, byte[] nonce)
    {
        // Length-prefixed fields avoid ambiguous concatenation. The service stores
        // these exact bytes, so the client never gets to redefine the signed data.
        using var stream = new MemoryStream(128);
        using var writer = new BinaryWriter(stream, Encoding.UTF8, leaveOpen: true);
        writer.Write("VaultDrop");
        writer.Write(1);
        writer.Write(operation.ToString());
        writer.Write(id);
        writer.Write(expires.ToUnixTimeMilliseconds());
        writer.Write(nonce.Length);
        writer.Write(nonce);
        writer.Flush();
        return stream.ToArray();
    }

    private static BrokerSecurityException InvalidChallenge() =>
        new(BrokerErrorCodes.InvalidChallenge, "That Windows Hello request is not valid. Try again.");
}
