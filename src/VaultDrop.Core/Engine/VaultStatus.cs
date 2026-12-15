namespace VaultDrop.Core.Engine;

public enum VaultState { NoVault, Locked, MountedLocked, Unlocked }

/// <summary>
/// The provider which protects the broker's local BitLocker secret. This is
/// read from the stored wrapped-secret envelope, not inferred from whether a
/// TPM happens to be available when status is requested.
/// </summary>
public enum MachineSecretProtectionProvider
{
    Tpm = 1,
    Software = 2,
}

/// <summary>The protection state of the Windows operating-system volume.</summary>
public enum WindowsVolumeEncryptionState
{
    Unknown = 0,
    Protected = 1,
    Unprotected = 2,
}

public sealed record VaultStatus(
    VaultState State,
    string? Drive,
    long? FreeBytes,
    string? VaultPath = null,
    MachineSecretProtectionProvider? MachineSecretProtection = null,
    WindowsVolumeEncryptionState WindowsVolumeEncryption = WindowsVolumeEncryptionState.Unknown);
