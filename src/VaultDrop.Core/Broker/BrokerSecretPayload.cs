using System.Buffers.Binary;
using System.Security.Cryptography;
using System.Text;

namespace VaultDrop.Core.Broker;

/// <summary>
/// Binds the encrypted BitLocker secret to the security-critical broker
/// settings. An offline edit to the owner, vault identity, or Windows Hello
/// key therefore cannot reuse an existing wrapped secret.
/// </summary>
internal static class BrokerSecretPayload
{
    // Version 3 also binds the durable recovery-delivery transaction. Older
    // payloads must not be interpreted under the stronger format.
    private static ReadOnlySpan<byte> Magic => "VDBND3"u8;
    private const int BindingLength = 32;

    public static byte[] Create(ReadOnlySpan<byte> secret, BrokerSettings settings)
    {
        if (secret.Length is < 48 or > 128 || secret.ContainsAnyExceptInRange((byte)0x21, (byte)0x7e))
            throw new CryptographicException("The broker secret is invalid.");

        var binding = ComputeBinding(settings);
        try
        {
            var result = new byte[Magic.Length + sizeof(ushort) + BindingLength + secret.Length];
            Magic.CopyTo(result);
            BinaryPrimitives.WriteUInt16LittleEndian(result.AsSpan(Magic.Length), (ushort)secret.Length);
            binding.CopyTo(result, Magic.Length + sizeof(ushort));
            secret.CopyTo(result.AsSpan(Magic.Length + sizeof(ushort) + BindingLength));
            return result;
        }
        finally { CryptographicOperations.ZeroMemory(binding); }
    }

    public static byte[] Open(ReadOnlySpan<byte> payload, BrokerSettings settings)
    {
        const int headerLength = 6 + sizeof(ushort) + BindingLength;
        if (payload.Length < headerLength + 48 || !payload.StartsWith(Magic))
            throw new CryptographicException("The broker secret binding is invalid.");

        var secretLength = BinaryPrimitives.ReadUInt16LittleEndian(payload.Slice(Magic.Length, sizeof(ushort)));
        if (secretLength is < 48 or > 128 || payload.Length != headerLength + secretLength)
            throw new CryptographicException("The broker secret binding is invalid.");

        var expectedBinding = ComputeBinding(settings);
        try
        {
            var storedBinding = payload.Slice(Magic.Length + sizeof(ushort), BindingLength);
            if (!CryptographicOperations.FixedTimeEquals(storedBinding, expectedBinding))
                throw new CryptographicException("The broker settings do not match the wrapped secret.");

            var secret = payload[headerLength..].ToArray();
            if (secret.AsSpan().ContainsAnyExceptInRange((byte)0x21, (byte)0x7e))
            {
                CryptographicOperations.ZeroMemory(secret);
                throw new CryptographicException("The broker secret is invalid.");
            }
            return secret;
        }
        finally { CryptographicOperations.ZeroMemory(expectedBinding); }
    }

    internal static byte[] ComputeBinding(BrokerSettings settings)
    {
        using var hash = IncrementalHash.CreateHash(HashAlgorithmName.SHA256);
        Span<byte> number = stackalloc byte[sizeof(int)];
        BinaryPrimitives.WriteInt32LittleEndian(number, settings.Version);
        hash.AppendData(number);
        Append(hash, settings.OwnerSid);
        Append(hash, settings.VhdPath);
        Append(hash, settings.VolumeGuidPath ?? string.Empty);
        Append(hash, settings.VolumeRelativePath ?? string.Empty);
        Append(hash, settings.DeviceProtectorId ?? string.Empty);
        Append(hash, settings.RetiredDeviceProtectorId ?? string.Empty);
        Append(hash, settings.PendingRecoveryDeliveryId ?? string.Empty);
        Append(hash, settings.AcknowledgedRecoveryDeliveryId ?? string.Empty);
        Span<byte> transactionState = stackalloc byte[1];
        transactionState[0] = settings.Provisioning ? (byte)1 : (byte)0;
        Append(hash, transactionState);

        byte[] publicKey;
        try { publicKey = Convert.FromBase64String(settings.HelloPublicKeyBase64); }
        catch (FormatException ex) { throw new CryptographicException("The Windows Hello binding is invalid.", ex); }
        try { Append(hash, publicKey); }
        finally { CryptographicOperations.ZeroMemory(publicKey); }
        return hash.GetHashAndReset();
    }

    private static void Append(IncrementalHash hash, string value)
    {
        var bytes = Encoding.UTF8.GetBytes(value);
        try { Append(hash, bytes); }
        finally { CryptographicOperations.ZeroMemory(bytes); }
    }

    private static void Append(IncrementalHash hash, ReadOnlySpan<byte> value)
    {
        Span<byte> length = stackalloc byte[sizeof(int)];
        BinaryPrimitives.WriteInt32LittleEndian(length, value.Length);
        hash.AppendData(length);
        hash.AppendData(value);
    }
}
