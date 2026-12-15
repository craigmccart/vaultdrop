using System.Buffers.Binary;
using System.Security.Cryptography;
using VaultDrop.Core.Broker;

namespace VaultDrop.Core.Tests.Broker;

public sealed class HelloSignatureVerifierTests
{
    [Theory]
    [InlineData(true)]
    [InlineData(false)]
    public void VerifiesRsaSha256SignaturesFromBCryptPublicBlob(bool pss)
    {
        using var rsa = RSA.Create(2048);
        var payload = "VaultDrop test challenge"u8.ToArray();
        var signature = rsa.SignData(payload, HashAlgorithmName.SHA256,
            pss ? RSASignaturePadding.Pss : RSASignaturePadding.Pkcs1);
        var publicBlob = ToBCryptPublicBlob(rsa.ExportParameters(false));

        Assert.True(HelloSignatureVerifier.Verify(publicBlob, payload, signature));
        payload[0] ^= 0x40;
        Assert.False(HelloSignatureVerifier.Verify(publicBlob, payload, signature));
    }

    [Fact]
    public void RejectsMalformedOrUndersizedKeys()
    {
        Assert.False(HelloSignatureVerifier.Verify([1, 2, 3], [4], [5]));

        using var weak = RSA.Create(1024);
        var payload = new byte[] { 1, 2, 3 };
        var signature = weak.SignData(payload, HashAlgorithmName.SHA256, RSASignaturePadding.Pkcs1);
        Assert.False(HelloSignatureVerifier.Verify(
            ToBCryptPublicBlob(weak.ExportParameters(false)), payload, signature));
    }

    [Fact]
    public void RejectsRsaExponentOneEvenWithA2048BitModulus()
    {
        using var rsa = RSA.Create(2048);
        var parameters = rsa.ExportParameters(false);
        parameters.Exponent = [1];

        Assert.False(HelloSignatureVerifier.IsSupportedKey(ToBCryptPublicBlob(parameters)));
    }

    internal static byte[] ToBCryptPublicBlob(RSAParameters parameters)
    {
        const uint bcryptRsaPublicMagic = 0x31415352; // RSA1
        var exponent = parameters.Exponent!;
        var modulus = parameters.Modulus!;
        var blob = new byte[24 + exponent.Length + modulus.Length];
        BinaryPrimitives.WriteUInt32LittleEndian(blob.AsSpan(0, 4), bcryptRsaPublicMagic);
        BinaryPrimitives.WriteUInt32LittleEndian(blob.AsSpan(4, 4), (uint)(modulus.Length * 8));
        BinaryPrimitives.WriteUInt32LittleEndian(blob.AsSpan(8, 4), (uint)exponent.Length);
        BinaryPrimitives.WriteUInt32LittleEndian(blob.AsSpan(12, 4), (uint)modulus.Length);
        exponent.CopyTo(blob, 24);
        modulus.CopyTo(blob, 24 + exponent.Length);
        return blob;
    }
}
