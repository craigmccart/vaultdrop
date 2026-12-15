using System.Security.Cryptography;

namespace VaultDrop.Core.Broker;

/// <summary>
/// Versioned, printable storage format for a per-PC BitLocker external key.
/// The envelope fits the existing authenticated broker payload while remaining
/// unambiguous from legacy password secrets.
/// </summary>
internal static class DeviceSecretEnvelope
{
    internal const string ExternalKeyPrefix = "VDEK1:";
    private const string Hex = "0123456789ABCDEF";

    internal static byte[] GenerateExternalKeyEnvelopeBytes()
    {
        var random = RandomNumberGenerator.GetBytes(32);
        var envelope = new byte[ExternalKeyPrefix.Length + random.Length * 2];
        try
        {
            "VDEK1:"u8.CopyTo(envelope);
            for (var i = 0; i < random.Length; i++)
            {
                envelope[ExternalKeyPrefix.Length + i * 2] = (byte)Hex[random[i] >> 4];
                envelope[ExternalKeyPrefix.Length + i * 2 + 1] =
                    (byte)Hex[random[i] & 0x0f];
            }
            return envelope;
        }
        finally
        {
            CryptographicOperations.ZeroMemory(random);
        }
    }

    /// <summary>
    /// Returns null for the legacy password format. Any value presenting itself
    /// as a versioned VDEK envelope must be valid and supported, or it fails
    /// closed instead of being downgraded to a password.
    /// </summary>
    internal static byte[]? DecodeExternalKeyOrNull(ReadOnlySpan<char> secret)
    {
        if (!secret.StartsWith("VDEK", StringComparison.OrdinalIgnoreCase)) return null;
        if (!secret.StartsWith(ExternalKeyPrefix, StringComparison.Ordinal))
            throw new FormatException("The external device-key envelope version is unsupported.");

        var hex = secret[ExternalKeyPrefix.Length..];
        if (hex.Length != 64 || hex.ContainsAnyExcept(Hex))
            throw new FormatException("The external device-key envelope is malformed.");
        return Convert.FromHexString(hex);
    }
}
