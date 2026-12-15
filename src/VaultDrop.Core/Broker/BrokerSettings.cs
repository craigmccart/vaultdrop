using VaultDrop.Core.Engine;

namespace VaultDrop.Core.Broker;

public sealed record BrokerSettings
{
    public int Version { get; init; } = 1;
    public string OwnerSid { get; init; } = "";
    public string VhdPath { get; init; } = "";
    public string? VolumeGuidPath { get; init; }
    public string? VolumeRelativePath { get; init; }
    public string HelloPublicKeyBase64 { get; init; } = "";
    public string? WrappedSecretBase64 { get; init; }
    public string? DeviceProtectorId { get; init; }
    public string? RetiredDeviceProtectorId { get; init; }
    public string? PendingReenrolSecretBase64 { get; init; }
    public string? PendingReenrolHelloPublicKeyBase64 { get; init; }
    public string? PendingReenrolRecoveryDeliveryId { get; init; }
    public string? PendingRecoveryBase64 { get; init; }
    public string? PendingRecoveryDeliveryId { get; init; }
    public string? AcknowledgedRecoveryDeliveryId { get; init; }
    public bool Provisioning { get; init; }
}

public interface IBrokerSettingsStore
{
    BrokerSettings Load();
    void Save(BrokerSettings settings);
}

public interface ISecretProtector
{
    byte[] Protect(ReadOnlySpan<byte> plaintext);
    byte[] Unprotect(ReadOnlySpan<byte> ciphertext);
    void Delete(ReadOnlySpan<byte> ciphertext) { }
}

/// <summary>The privileged disk boundary used by the broker coordinator.</summary>
public interface IBrokerVaultPlatform
{
    Task<VaultStatus> GetStatusAsync(CancellationToken cancellationToken = default);
    Task<PlatformCreateResult> CreateAsync(int sizeMb, ReadOnlyMemory<char> secret,
        IProgress<string>? progress = null, CancellationToken cancellationToken = default);
    Task<PlatformCreateResult> ResumeCreateAsync(ReadOnlyMemory<char> secret,
        CancellationToken cancellationToken = default) =>
        throw new VaultOperationException(
            "VaultDrop could not resume the interrupted vault creation.",
            "The broker platform does not implement provisioning recovery.");
    Task<string> EnrolExistingAsync(string recoveryPassword, ReadOnlyMemory<char> secret,
        CancellationToken cancellationToken = default);
    Task<string?> VerifyExistingEnrolmentAsync(string recoveryPassword, ReadOnlyMemory<char> secret,
        CancellationToken cancellationToken = default) =>
        throw new VaultOperationException(
            "VaultDrop could not verify the existing device enrolment.",
            "The broker platform does not implement locked enrolment verification.");
    Task UnlockAsync(ReadOnlyMemory<char> secret, CancellationToken cancellationToken = default);
    Task UnlockWithRecoveryAsync(string recoveryPassword, CancellationToken cancellationToken = default);
    Task LockAsync(CancellationToken cancellationToken = default);
    Task RemoveDeviceProtectorAsync(string protectorId, CancellationToken cancellationToken = default) =>
        Task.CompletedTask;
}

public sealed record CreateVaultResult(
    string? RecoveryPassword,
    string? RecoveryDeliveryId = null,
    string? VaultPath = null,
    bool RecoveryAcknowledged = false);
public sealed record PlatformCreateResult(string RecoveryPassword, string? DeviceProtectorId);
