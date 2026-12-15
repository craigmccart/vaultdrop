using System.Buffers.Binary;
using System.Security.Cryptography;
using System.Text;

namespace VaultDrop.Core.Broker;

internal enum MachineSecretProtection : byte
{
    Tpm = 1,
    Software = 2,
}

internal interface IMachineSecretCipher
{
    byte[] Encrypt(MachineSecretProtection protection, string keyName, ReadOnlySpan<byte> plaintext);
    byte[] Decrypt(MachineSecretProtection protection, string keyName, ReadOnlySpan<byte> ciphertext);
    void Delete(MachineSecretProtection protection, string keyName);
}

/// <summary>
/// Prefers a non-exportable TPM key, but falls back to the Windows software KSP
/// when the machine has no usable TPM. The envelope records the provider so the
/// same key store is used during recovery.
/// </summary>
internal sealed class FallbackMachineSecretProtector(
    IMachineSecretCipher cipher, string keyNamePrefix) : ISecretProtector
{
    private static ReadOnlySpan<byte> Magic => "VDKSP2"u8;
    private readonly object _gate = new();

    public MachineSecretProtection? LastProtection { get; private set; }

    public byte[] Protect(ReadOnlySpan<byte> plaintext)
    {
        lock (_gate)
        {
            var uniqueKeyName = $"{keyNamePrefix}.{Guid.NewGuid():N}";
            byte[] ciphertext;
            MachineSecretProtection protection;
            try
            {
                ciphertext = cipher.Encrypt(MachineSecretProtection.Tpm, uniqueKeyName, plaintext);
                protection = MachineSecretProtection.Tpm;
            }
            catch (CryptographicException ex) when (IsUnavailableTpm(ex.HResult))
            {
                ciphertext = cipher.Encrypt(MachineSecretProtection.Software, uniqueKeyName, plaintext);
                protection = MachineSecretProtection.Software;
            }

            try
            {
                LastProtection = protection;
                return CreateEnvelope(protection, uniqueKeyName, ciphertext);
            }
            finally { CryptographicOperations.ZeroMemory(ciphertext); }
        }
    }

    private static bool IsUnavailableTpm(int hResult) => hResult is
        unchecked((int)0x80090029) or // NTE_NOT_SUPPORTED
        unchecked((int)0x80090030) or // NTE_DEVICE_NOT_READY
        unchecked((int)0x80090035) or // NTE_DEVICE_NOT_FOUND
        unchecked((int)0x80280006) or // TPM_E_DEACTIVATED
        unchecked((int)0x80280007) or // TPM_E_DISABLED
        unchecked((int)0x8028400F);   // TBS_E_TPM_NOT_FOUND

    public byte[] Unprotect(ReadOnlySpan<byte> ciphertext)
    {
        lock (_gate)
        {
            var (protection, keyName, payload) = ReadEnvelope(ciphertext);
            try
            {
                LastProtection = protection;
                return cipher.Decrypt(protection, keyName, payload);
            }
            finally { CryptographicOperations.ZeroMemory(payload); }
        }
    }

    /// <summary>
    /// Reads the provider recorded in an existing envelope without opening its
    /// secret or trying whichever providers are available on this boot.
    /// </summary>
    public MachineSecretProtection InspectProtection(ReadOnlySpan<byte> ciphertext)
    {
        lock (_gate)
        {
            var (protection, _, payload) = ReadEnvelope(ciphertext);
            try { return protection; }
            finally { CryptographicOperations.ZeroMemory(payload); }
        }
    }

    public void Delete(ReadOnlySpan<byte> ciphertext)
    {
        lock (_gate)
        {
            var (protection, keyName, payload) = ReadEnvelope(ciphertext);
            try { cipher.Delete(protection, keyName); }
            finally { CryptographicOperations.ZeroMemory(payload); }
        }
    }

    private byte[] CreateEnvelope(MachineSecretProtection protection, string keyName,
        ReadOnlySpan<byte> ciphertext)
    {
        var name = Encoding.UTF8.GetBytes(keyName);
        try
        {
            if (name.Length > 512) throw new CryptographicException("The machine key name is too long.");
            var envelope = new byte[Magic.Length + sizeof(byte) + sizeof(ushort) + name.Length + ciphertext.Length];
            Magic.CopyTo(envelope);
            envelope[Magic.Length] = (byte)protection;
            BinaryPrimitives.WriteUInt16LittleEndian(
                envelope.AsSpan(Magic.Length + sizeof(byte)), (ushort)name.Length);
            name.CopyTo(envelope, Magic.Length + sizeof(byte) + sizeof(ushort));
            ciphertext.CopyTo(envelope.AsSpan(Magic.Length + sizeof(byte) + sizeof(ushort) + name.Length));
            return envelope;
        }
        finally { CryptographicOperations.ZeroMemory(name); }
    }

    private (MachineSecretProtection Protection, string KeyName, byte[] Ciphertext)
        ReadEnvelope(ReadOnlySpan<byte> value)
    {
        var headerLength = Magic.Length + sizeof(byte) + sizeof(ushort);
        if (value.Length < headerLength + 1 + 128 || !value.StartsWith(Magic))
            throw new CryptographicException("The wrapped-secret envelope is invalid.");

        var protection = (MachineSecretProtection)value[Magic.Length];
        if (protection is not MachineSecretProtection.Tpm and not MachineSecretProtection.Software)
            throw new CryptographicException("The wrapped-secret provider is invalid.");

        var nameLength = BinaryPrimitives.ReadUInt16LittleEndian(
            value.Slice(Magic.Length + sizeof(byte), sizeof(ushort)));
        var payloadOffset = headerLength + nameLength;
        if (nameLength == 0 || payloadOffset + 128 > value.Length)
            throw new CryptographicException("The wrapped-secret envelope is invalid.");

        var storedKeyName = Encoding.UTF8.GetString(value.Slice(headerLength, nameLength));
        if (!storedKeyName.StartsWith(keyNamePrefix + ".", StringComparison.Ordinal)
            || storedKeyName.Length != keyNamePrefix.Length + 33
            || !storedKeyName[(keyNamePrefix.Length + 1)..].All(Uri.IsHexDigit))
            throw new CryptographicException("The wrapped-secret key name is invalid.");

        return (protection, storedKeyName, value[payloadOffset..].ToArray());
    }
}
