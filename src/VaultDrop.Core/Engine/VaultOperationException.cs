namespace VaultDrop.Core.Engine;

public class VaultOperationException(string message, string detail) : Exception(message)
{
    public string Detail { get; } = detail;
}

/// <summary>
/// The user's password was rejected by BitLocker. Derives from
/// VaultOperationException so callers catching the general failure type still
/// handle it; catch this first where a re-prompt is the right response.
/// </summary>
public sealed class WrongPasswordException()
    : VaultOperationException("That password did not unlock the vault.", "Unlock-BitLocker rejected the supplied password.");

/// <summary>
/// A direct Win32_EncryptableVolume method returned a non-zero provider code.
/// The exact code is preserved until the real BitLocker smoke test establishes
/// which value, if any, specifically means a wrong external key.
/// </summary>
public sealed class BitLockerWmiResultException(uint returnValue)
    : VaultOperationException(
        "BitLocker could not use this PC's vault key.",
        $"Win32_EncryptableVolume returned 0x{returnValue:X8}.")
{
    public uint ReturnValue { get; } = returnValue;
}
