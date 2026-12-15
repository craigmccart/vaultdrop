using System.Security.Cryptography;
using VaultDrop.Core.Broker;

namespace VaultDrop.Core.Tests.Broker;

public sealed class EmbeddedPayloadTests : IDisposable
{
    private readonly string _directory = Directory.CreateTempSubdirectory("vdpayload").FullName;

    public void Dispose() => Directory.Delete(_directory, recursive: true);

    [Fact]
    public void ExtractVerified_WritesOnlyBytesCoveredByTheBuildManifest()
    {
        byte[] payload = "trusted setup payload"u8.ToArray();
        var expectedHash = Convert.ToHexString(SHA256.HashData(payload));
        var destination = Path.Combine(_directory, "VaultDrop.Setup.exe");

        using var source = new MemoryStream(payload, writable: false);
        EmbeddedPayload.ExtractVerified(source, destination, expectedHash);

        Assert.Equal(payload, File.ReadAllBytes(destination));
    }

    [Fact]
    public void ExtractVerified_WhenThePayloadHashDiffers_LeavesExistingFileUntouched()
    {
        var destination = Path.Combine(_directory, "VaultDrop.Broker.exe");
        File.WriteAllText(destination, "existing broker");
        using var source = new MemoryStream("tampered broker"u8.ToArray(), writable: false);
        var expectedHash = Convert.ToHexString(SHA256.HashData("trusted broker"u8));

        Assert.Throws<CryptographicException>(() =>
            EmbeddedPayload.ExtractVerified(source, destination, expectedHash));

        Assert.Equal("existing broker", File.ReadAllText(destination));
        Assert.DoesNotContain(Directory.EnumerateFiles(_directory), path =>
            Path.GetFileName(path).Contains(".new-", StringComparison.Ordinal));
    }

    [Fact]
    public void Verify_RejectsAStagedExecutableChangedAfterExtraction()
    {
        using var staged = new MemoryStream("replacement setup"u8.ToArray(), writable: false);
        var expectedHash = Convert.ToHexString(SHA256.HashData("trusted setup"u8));

        Assert.Throws<CryptographicException>(() => EmbeddedPayload.Verify(staged, expectedHash));
    }

    [Theory]
    [InlineData("")]
    [InlineData("not-a-sha256")]
    [InlineData("00")]
    public void ExtractVerified_RejectsMalformedManifestHashes(string hash)
    {
        using var source = new MemoryStream("payload"u8.ToArray(), writable: false);

        Assert.Throws<ArgumentException>(() => EmbeddedPayload.ExtractVerified(
            source, Path.Combine(_directory, "payload.exe"), hash));
    }
}
