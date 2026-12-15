using System.Security.Cryptography;
using VaultDrop.Core.Engine;

namespace VaultDrop.Core.Broker;

/// <summary>Runs all privileged VHDX and BitLocker work inside the broker process.</summary>
public sealed class VaultBrokerPlatform : IBrokerVaultPlatform
{
    private readonly Func<string?> _resolveVhdPath;
    private readonly VaultEngine _engine;

    public VaultBrokerPlatform(string vhdPath, VaultEngine engine) : this(() => vhdPath, engine) { }

    public VaultBrokerPlatform(Func<string?> resolveVhdPath, VaultEngine engine)
    {
        _resolveVhdPath = resolveVhdPath;
        _engine = engine;
    }

    public async Task<VaultStatus> GetStatusAsync(CancellationToken cancellationToken = default)
    {
        var vhdPath = _resolveVhdPath();
        if (vhdPath is null || !File.Exists(vhdPath))
            return new VaultStatus(VaultState.NoVault, null, null);
        using var pathLease = VaultPathLease.Acquire(vhdPath, requireExistingFile: true);
        var status = (await _engine.GetStatusAsync(pathLease.FullPath, cancellationToken)) with
        {
            VaultPath = pathLease.FullPath,
        };
        pathLease.VerifyFileIdentity();
        return status;
    }

    public async Task<PlatformCreateResult> CreateAsync(int sizeMb, ReadOnlyMemory<char> secret,
        IProgress<string>? progress = null, CancellationToken cancellationToken = default)
    {
        var vhdPath = RequireVhdPath();
        using var pathLease = VaultPathLease.Acquire(vhdPath, requireExistingFile: false);
        var created = await _engine.CreateVaultWithMetadataAsync(pathLease.FullPath, sizeMb, secret, progress,
            cancellationToken);
        return new PlatformCreateResult(created.RecoveryPassword, created.DeviceProtectorId);
    }

    public async Task<PlatformCreateResult> ResumeCreateAsync(ReadOnlyMemory<char> secret,
        CancellationToken cancellationToken = default)
    {
        var vhdPath = RequireVhdPath();
        using var pathLease = VaultPathLease.Acquire(vhdPath, requireExistingFile: true);
        await LockPinnedAsync(pathLease, cancellationToken);
        var mountPoint = await _engine.MountAsync(pathLease.FullPath, cancellationToken);
        Exception? resumeFailure = null;
        try
        {
            await _engine.UnlockAsync(mountPoint, secret, cancellationToken);
            var protectors = await _engine.GetProvisioningProtectorsAsync(
                mountPoint, cancellationToken);
            if (!string.IsNullOrWhiteSpace(protectors.RecoveryPassword))
            {
                pathLease.VerifyFileIdentity();
                return new PlatformCreateResult(
                    protectors.RecoveryPassword, protectors.DeviceProtectorId);
            }

            var recovery = await _engine.AddRecoveryProtectorAsync(
                mountPoint, cancellationToken);
            pathLease.VerifyFileIdentity();
            return new PlatformCreateResult(
                recovery.RecoveryPassword, protectors.DeviceProtectorId);
        }
        catch (Exception ex)
        {
            resumeFailure = ex;
            throw;
        }
        finally
        {
            try { await LockPinnedAsync(pathLease, cancellationToken); }
            catch when (resumeFailure is not null)
            {
                // Preserve the recovery error. The broker's fail-lock handler
                // and service shutdown both make another verified lock attempt.
            }
        }
    }

    public async Task<string> EnrolExistingAsync(string recoveryPassword, ReadOnlyMemory<char> secret,
        CancellationToken cancellationToken = default)
    {
        var externalKey = DecodeExternalKey(secret.Span);
        // Recovery proof must start from a locked volume. BitLocker treats an
        // unlock request against an already-open volume as success without
        // checking the supplied recovery password, which would otherwise let
        // a different client piggyback on an earlier recovery-opened session.
        var vhdPath = RequireVhdPath();
        using var pathLease = VaultPathLease.Acquire(vhdPath, requireExistingFile: true);
        await LockPinnedAsync(pathLease, cancellationToken);
        var mountPoint = await _engine.MountAsync(pathLease.FullPath, cancellationToken);
        Exception? enrolmentFailure = null;
        try
        {
            await _engine.UnlockWithRecoveryAsync(mountPoint, recoveryPassword, cancellationToken);
            string protectorId;
            if (externalKey is not null)
                protectorId = await _engine.AddExternalKeyProtectorAsync(
                    mountPoint, externalKey, cancellationToken);
            else
            {
                protectorId = await _engine.AddPasswordProtectorAsync(
                    mountPoint, secret, cancellationToken);
            }
            pathLease.VerifyFileIdentity();
            return protectorId;
        }
        catch (Exception ex)
        {
            enrolmentFailure = ex;
            throw;
        }
        finally
        {
            try { await ClosePinnedAsync(pathLease, cancellationToken); }
            catch when (enrolmentFailure is not null)
            {
                // Preserve the original error. The broker watchdog and service
                // shutdown both make another best-effort lock attempt.
            }
            if (externalKey is not null) CryptographicOperations.ZeroMemory(externalKey);
        }
    }

    public async Task<string?> VerifyExistingEnrolmentAsync(string recoveryPassword,
        ReadOnlyMemory<char> secret, CancellationToken cancellationToken = default)
    {
        var externalKey = DecodeExternalKey(secret.Span);
        var vhdPath = RequireVhdPath();
        using var pathLease = VaultPathLease.Acquire(vhdPath, requireExistingFile: true);
        Exception? proofFailure = null;
        string? verifiedProtectorId = null;
        try
        {
            // Neither proof may inherit an already-open volume. Keep one
            // identity-pinned lease across both independent lock/unlock cycles.
            await ClosePinnedAsync(pathLease, cancellationToken);
            var recoveryMountPoint = await _engine.MountAsync(
                pathLease.FullPath, cancellationToken);
            await _engine.UnlockWithRecoveryAsync(
                recoveryMountPoint, recoveryPassword, cancellationToken);
            pathLease.VerifyFileIdentity();

            await ClosePinnedAsync(pathLease, cancellationToken);
            var deviceMountPoint = await _engine.MountAsync(
                pathLease.FullPath, cancellationToken);
            if (externalKey is not null)
                verifiedProtectorId = await _engine.UnlockWithExternalKeyAsync(
                    deviceMountPoint, externalKey, cancellationToken);
            else
            {
                await _engine.UnlockAsync(deviceMountPoint, secret, cancellationToken);
            }
            pathLease.VerifyFileIdentity();
        }
        catch (Exception ex)
        {
            proofFailure = ex;
            throw;
        }
        finally
        {
            try { await ClosePinnedAsync(pathLease, CancellationToken.None); }
            catch when (proofFailure is not null)
            {
                // Preserve the proof failure. The dispatcher fail-lock path
                // performs another verified close and terminates on failure.
            }
            if (externalKey is not null) CryptographicOperations.ZeroMemory(externalKey);
        }
        return verifiedProtectorId;
    }

    public async Task UnlockAsync(ReadOnlyMemory<char> secret, CancellationToken cancellationToken = default)
    {
        var externalKey = DecodeExternalKey(secret.Span);
        var vhdPath = RequireVhdPath();
        using var pathLease = VaultPathLease.Acquire(vhdPath, requireExistingFile: true);
        var mountPoint = await _engine.MountAsync(pathLease.FullPath, cancellationToken);
        try
        {
            if (externalKey is not null)
                await _engine.UnlockWithExternalKeyAsync(
                    mountPoint, externalKey, cancellationToken);
            else
            {
                await _engine.UnlockAsync(mountPoint, secret, cancellationToken);
            }
            await _engine.AssignDriveLetterAsync(pathLease.FullPath, cancellationToken);
            pathLease.VerifyFileIdentity();
        }
        catch
        {
            try { await _engine.DetachAsync(pathLease.FullPath, cancellationToken); } catch { }
            throw;
        }
        finally
        {
            if (externalKey is not null) CryptographicOperations.ZeroMemory(externalKey);
        }
    }

    public async Task UnlockWithRecoveryAsync(string recoveryPassword,
        CancellationToken cancellationToken = default)
    {
        var vhdPath = RequireVhdPath();
        using var pathLease = VaultPathLease.Acquire(vhdPath, requireExistingFile: true);
        await LockPinnedAsync(pathLease, cancellationToken);
        var mountPoint = await _engine.MountAsync(pathLease.FullPath, cancellationToken);
        Exception? recoveryFailure = null;
        try
        {
            await _engine.UnlockWithRecoveryAsync(mountPoint, recoveryPassword, cancellationToken);
            await _engine.AssignDriveLetterAsync(pathLease.FullPath, cancellationToken);
            pathLease.VerifyFileIdentity();
        }
        catch (Exception ex)
        {
            recoveryFailure = ex;
            throw;
        }
        finally
        {
            if (recoveryFailure is not null)
            {
                try { await ClosePinnedAsync(pathLease, cancellationToken); }
                catch
                {
                    // Preserve the recovery error. The broker's fail-lock
                    // handler makes another verified close attempt.
                }
            }
        }
    }

    public async Task LockAsync(CancellationToken cancellationToken = default)
    {
        var vhdPath = _resolveVhdPath();
        if (vhdPath is null || !File.Exists(vhdPath)) return;
        using var pathLease = VaultPathLease.Acquire(vhdPath, requireExistingFile: true);
        await LockPinnedAsync(pathLease, cancellationToken);
    }

    private async Task LockPinnedAsync(VaultPathLease pathLease,
        CancellationToken cancellationToken)
    {
        var status = await _engine.GetStatusAsync(pathLease.FullPath, cancellationToken);
        if (status.State is VaultState.Unlocked or VaultState.MountedLocked)
        {
            if (status.Drive is null) await _engine.DetachAsync(pathLease.FullPath, cancellationToken);
            else await _engine.LockAsync(status.Drive, pathLease.FullPath, cancellationToken);
        }
        pathLease.VerifyFileIdentity();
    }

    private async Task ClosePinnedAsync(VaultPathLease pathLease,
        CancellationToken cancellationToken)
    {
        var status = await _engine.GetStatusAsync(pathLease.FullPath, cancellationToken);
        if (status.State == VaultState.Unlocked)
        {
            var drive = status.Drive
                ?? await _engine.AssignDriveLetterAsync(pathLease.FullPath, cancellationToken);
            await _engine.LockAsync(drive, pathLease.FullPath, cancellationToken);
        }
        else if (status.State == VaultState.MountedLocked)
            await _engine.DetachAsync(pathLease.FullPath, cancellationToken);
        pathLease.VerifyFileIdentity();
    }

    public async Task RemoveDeviceProtectorAsync(string protectorId,
        CancellationToken cancellationToken = default)
    {
        var vhdPath = RequireVhdPath();
        using var pathLease = VaultPathLease.Acquire(vhdPath, requireExistingFile: true);
        var status = await _engine.GetStatusAsync(pathLease.FullPath, cancellationToken);
        if (status.State != VaultState.Unlocked)
            throw new VaultOperationException(
                "The vault must be unlocked before the previous device protector can be retired.",
                $"Current state: {status.State}");
        var drive = status.Drive
            ?? await _engine.AssignDriveLetterAsync(pathLease.FullPath, cancellationToken);
        var protectors = await _engine.GetKeyProtectorsAsync(drive, cancellationToken);
        var target = protectors.FirstOrDefault(protector =>
            string.Equals(protector.Id, protectorId, StringComparison.OrdinalIgnoreCase));
        if (target is null) return;
        if (!string.Equals(target.Type, "Password", StringComparison.OrdinalIgnoreCase)
            && !string.Equals(target.Type, "ExternalKey", StringComparison.OrdinalIgnoreCase))
            throw new VaultOperationException(
                "VaultDrop refused to retire a non-device BitLocker protector.",
                $"Protector {protectorId} is type {target.Type}.");
        if (!protectors.Any(protector =>
                string.Equals(protector.Type, "RecoveryPassword", StringComparison.OrdinalIgnoreCase)))
            throw new VaultOperationException(
                "VaultDrop refused to retire the device protector because no recovery protector remains.",
                "Save or add a BitLocker recovery protector before retrying.");
        await _engine.RemoveKeyProtectorAsync(drive, protectorId, cancellationToken);
        pathLease.VerifyFileIdentity();
    }

    private string RequireVhdPath() => _resolveVhdPath()
        ?? throw new VaultOperationException(
            "The drive containing the vault is not connected.",
            "Windows could not find the enrolled volume identity.");

    private static byte[]? DecodeExternalKey(ReadOnlySpan<char> secret)
    {
        try
        {
            return DeviceSecretEnvelope.DecodeExternalKeyOrNull(secret);
        }
        catch (FormatException)
        {
            throw new VaultOperationException(
                "VaultDrop could not read this PC's protected vault key.",
                "The wrapped VDEK1 device-key envelope is invalid.");
        }
    }
}
