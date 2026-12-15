using System.Buffers.Binary;
using System.Security.Cryptography;

namespace VaultDrop.Core.Broker;

/// <summary>Verifies signatures made by a Windows Hello KeyCredential RSA key.</summary>
public static class HelloSignatureVerifier
{
    private const uint BCryptRsaPublicMagic = 0x31415352; // BCRYPT_RSAPUBLIC_MAGIC / "RSA1"
    private const int HeaderBytes = 24;

    public static bool Verify(ReadOnlySpan<byte> publicBlob, ReadOnlySpan<byte> payload,
        ReadOnlySpan<byte> signature)
    {
        try
        {
            if (!TryReadKey(publicBlob, out var parameters)) return false;
            using var rsa = RSA.Create();
            rsa.ImportParameters(parameters);

            // KeyCredential implementations have shipped with both documented
            // SHA-256 encodings. Accepting either retains the same RSA security.
            return rsa.VerifyData(payload, signature, HashAlgorithmName.SHA256, RSASignaturePadding.Pss)
                || rsa.VerifyData(payload, signature, HashAlgorithmName.SHA256, RSASignaturePadding.Pkcs1);
        }
        catch (CryptographicException) { return false; }
        catch (ArgumentException) { return false; }
    }

    public static bool IsSupportedKey(ReadOnlySpan<byte> publicBlob) =>
        TryReadKey(publicBlob, out _);

    private static bool TryReadKey(ReadOnlySpan<byte> blob, out RSAParameters parameters)
    {
        parameters = default;
        if (blob.Length < HeaderBytes) return false;
        if (BinaryPrimitives.ReadUInt32LittleEndian(blob[..4]) != BCryptRsaPublicMagic) return false;

        var bits = BinaryPrimitives.ReadUInt32LittleEndian(blob.Slice(4, 4));
        var exponentBytes = BinaryPrimitives.ReadUInt32LittleEndian(blob.Slice(8, 4));
        var modulusBytes = BinaryPrimitives.ReadUInt32LittleEndian(blob.Slice(12, 4));
        var prime1Bytes = BinaryPrimitives.ReadUInt32LittleEndian(blob.Slice(16, 4));
        var prime2Bytes = BinaryPrimitives.ReadUInt32LittleEndian(blob.Slice(20, 4));

        if (bits < 2048 || bits > 16384 || bits % 8 != 0) return false;
        if (modulusBytes != bits / 8 || exponentBytes is 0 or > 8) return false;
        if (prime1Bytes != 0 || prime2Bytes != 0) return false; // public blobs contain no primes

        var required = checked(HeaderBytes + (int)exponentBytes + (int)modulusBytes);
        if (blob.Length != required) return false;

        // Windows Hello RSA credentials use the standard public exponent 65537.
        // Rejecting other values prevents malformed keys such as e=1 from
        // making every correctly-sized value look like a valid signature.
        var exponent = blob.Slice(HeaderBytes, (int)exponentBytes);
        if (exponent.Length != 3 || exponent[0] != 0x01 || exponent[1] != 0x00 || exponent[2] != 0x01)
            return false;

        parameters = new RSAParameters
        {
            Exponent = exponent.ToArray(),
            Modulus = blob.Slice(HeaderBytes + (int)exponentBytes, (int)modulusBytes).ToArray(),
        };
        return true;
    }
}
