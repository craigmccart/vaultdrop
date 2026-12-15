using VaultDrop.Core.Broker;
using VaultDrop.Core.Engine;

namespace VaultDrop.Broker;

/// <summary>
/// Adds host-security facts to ordinary broker status without changing the
/// privileged vault platform. Every mutating operation is delegated unchanged.
/// </summary>
internal sealed class SecurityStatusVaultPlatform(
    IBrokerVaultPlatform inner,
    Func<MachineSecretProtectionProvider?> readStoredMachineProtection,
    IWindowsVolumeEncryptionDetector windowsVolumeEncryption) : IBrokerVaultPlatform
{
    private static readonly TimeSpan DetectionTimeout = TimeSpan.FromSeconds(3);

    public async Task<VaultStatus> GetStatusAsync(
        CancellationToken cancellationToken = default)
    {
        var status = await inner.GetStatusAsync(cancellationToken);

        MachineSecretProtectionProvider? machineProtection;
        try { machineProtection = readStoredMachineProtection(); }
        catch { machineProtection = null; }

        var windowsProtection = WindowsVolumeEncryptionState.Unknown;
        using var detection = CancellationTokenSource.CreateLinkedTokenSource(cancellationToken);
        detection.CancelAfter(DetectionTimeout);
        try
        {
            windowsProtection = await windowsVolumeEncryption.DetectAsync(detection.Token);
        }
        catch (OperationCanceledException) when (!cancellationToken.IsCancellationRequested)
        {
            windowsProtection = WindowsVolumeEncryptionState.Unknown;
        }
        catch (OperationCanceledException)
        {
            throw;
        }
        catch
        {
            windowsProtection = WindowsVolumeEncryptionState.Unknown;
        }

        return status with
        {
            MachineSecretProtection = machineProtection,
            WindowsVolumeEncryption = windowsProtection,
        };
    }

    public Task<PlatformCreateResult> CreateAsync(int sizeMb, ReadOnlyMemory<char> secret,
        IProgress<string>? progress = null, CancellationToken cancellationToken = default) =>
        inner.CreateAsync(sizeMb, secret, progress, cancellationToken);

    public Task<PlatformCreateResult> ResumeCreateAsync(ReadOnlyMemory<char> secret,
        CancellationToken cancellationToken = default) =>
        inner.ResumeCreateAsync(secret, cancellationToken);

    public Task<string> EnrolExistingAsync(string recoveryPassword, ReadOnlyMemory<char> secret,
        CancellationToken cancellationToken = default) =>
        inner.EnrolExistingAsync(recoveryPassword, secret, cancellationToken);

    public Task<string?> VerifyExistingEnrolmentAsync(string recoveryPassword,
        ReadOnlyMemory<char> secret, CancellationToken cancellationToken = default) =>
        inner.VerifyExistingEnrolmentAsync(recoveryPassword, secret, cancellationToken);

    public Task UnlockAsync(ReadOnlyMemory<char> secret,
        CancellationToken cancellationToken = default) =>
        inner.UnlockAsync(secret, cancellationToken);

    public Task UnlockWithRecoveryAsync(string recoveryPassword,
        CancellationToken cancellationToken = default) =>
        inner.UnlockWithRecoveryAsync(recoveryPassword, cancellationToken);

    public Task LockAsync(CancellationToken cancellationToken = default) =>
        inner.LockAsync(cancellationToken);

    public Task RemoveDeviceProtectorAsync(string protectorId,
        CancellationToken cancellationToken = default) =>
        inner.RemoveDeviceProtectorAsync(protectorId, cancellationToken);
}
