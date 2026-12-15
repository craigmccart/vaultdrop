using System.Security.Cryptography;
using System.Text;

namespace VaultDrop.Core.Broker;

/// <summary>
/// Domain-separated encrypted payload for a pending BitLocker recovery key.
/// It cannot be substituted for the device-secret payload, and is bound to the
/// exact vault settings and one delivery transaction.
/// </summary>
internal static class BrokerRecoveryPayload
{
    private static ReadOnlySpan<byte> Magic => "VDRKY1"u8;
    private const int BindingLength = 32;
    private const int DeliveryIdLength = 16;
    private const int RecoveryLength = 55;

    public static byte[] Create(string recoveryPassword, BrokerSettings settings)
    {
        var deliveryId = RequireDeliveryId(settings);
        ValidateRecovery(recoveryPassword);
        var binding = BrokerSecretPayload.ComputeBinding(settings);
        var recovery = Encoding.ASCII.GetBytes(recoveryPassword);
        try
        {
            var result = new byte[Magic.Length + BindingLength + DeliveryIdLength + RecoveryLength];
            Magic.CopyTo(result);
            binding.CopyTo(result, Magic.Length);
            deliveryId.TryWriteBytes(result.AsSpan(Magic.Length + BindingLength, DeliveryIdLength));
            recovery.CopyTo(result, Magic.Length + BindingLength + DeliveryIdLength);
            return result;
        }
        finally
        {
            CryptographicOperations.ZeroMemory(binding);
            CryptographicOperations.ZeroMemory(recovery);
        }
    }

    public static string Open(ReadOnlySpan<byte> payload, BrokerSettings settings)
    {
        var expectedLength = Magic.Length + BindingLength + DeliveryIdLength + RecoveryLength;
        if (payload.Length != expectedLength || !payload.StartsWith(Magic))
            throw new CryptographicException("The pending recovery payload is invalid.");

        var expectedId = RequireDeliveryId(settings);
        Span<byte> expectedIdBytes = stackalloc byte[DeliveryIdLength];
        expectedId.TryWriteBytes(expectedIdBytes);
        var storedId = payload.Slice(Magic.Length + BindingLength, DeliveryIdLength);
        if (!CryptographicOperations.FixedTimeEquals(storedId, expectedIdBytes))
            throw new CryptographicException("The recovery delivery identifier does not match.");

        var expectedBinding = BrokerSecretPayload.ComputeBinding(settings);
        try
        {
            var storedBinding = payload.Slice(Magic.Length, BindingLength);
            if (!CryptographicOperations.FixedTimeEquals(storedBinding, expectedBinding))
                throw new CryptographicException("The recovery delivery settings do not match.");

            var recovery = Encoding.ASCII.GetString(
                payload.Slice(Magic.Length + BindingLength + DeliveryIdLength, RecoveryLength));
            ValidateRecovery(recovery);
            return recovery;
        }
        finally { CryptographicOperations.ZeroMemory(expectedBinding); }
    }

    private static Guid RequireDeliveryId(BrokerSettings settings)
    {
        if (settings.Provisioning
            || settings.AcknowledgedRecoveryDeliveryId is not null
            || !Guid.TryParseExact(settings.PendingRecoveryDeliveryId, "N", out var deliveryId))
            throw new CryptographicException("The recovery delivery transaction is invalid.");
        return deliveryId;
    }

    private static void ValidateRecovery(string recoveryPassword)
    {
        if (recoveryPassword.Length != RecoveryLength)
            throw new CryptographicException("The BitLocker recovery password is invalid.");
        for (var index = 0; index < recoveryPassword.Length; index++)
        {
            var expectedHyphen = index % 7 == 6;
            if (expectedHyphen
                    ? index != RecoveryLength - 1 && recoveryPassword[index] != '-'
                    : !char.IsAsciiDigit(recoveryPassword[index]))
                throw new CryptographicException("The BitLocker recovery password is invalid.");
        }
    }
}
