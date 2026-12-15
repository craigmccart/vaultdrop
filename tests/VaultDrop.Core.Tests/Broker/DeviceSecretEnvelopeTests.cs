using System.Text;
using VaultDrop.Core.Broker;

namespace VaultDrop.Core.Tests.Broker;

public sealed class DeviceSecretEnvelopeTests
{
    [Fact]
    public void GenerateExternalKey_UsesVdek1AndExactly32RandomBytes()
    {
        var envelope = DeviceSecretEnvelope.GenerateExternalKeyEnvelopeBytes();
        try
        {
            var text = Encoding.ASCII.GetString(envelope);
            Assert.StartsWith("VDEK1:", text, StringComparison.Ordinal);
            Assert.Equal(70, text.Length);
            Assert.All(text[6..], character =>
                Assert.Contains(character, "0123456789ABCDEF"));

            var decoded = DeviceSecretEnvelope.DecodeExternalKeyOrNull(text);
            Assert.NotNull(decoded);
            Assert.Equal(32, decoded.Length);
        }
        finally
        {
            Array.Clear(envelope);
        }
    }

    [Fact]
    public void Decode_DistinguishesExternalKeyFromLegacyPassword()
    {
        Assert.Null(DeviceSecretEnvelope.DecodeExternalKeyOrNull(new string('A', 64)));

        var decoded = DeviceSecretEnvelope.DecodeExternalKeyOrNull(
            "VDEK1:" + new string('A', 64));

        Assert.NotNull(decoded);
        Assert.Equal(32, decoded.Length);
    }

    [Theory]
    [InlineData("VDEK1:AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA")]
    [InlineData("VDEK1:AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA")]
    [InlineData("VDEK1:aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa")]
    [InlineData("VDEK1:ZAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA")]
    [InlineData("VDEK2:AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA")]
    [InlineData("vdek1:AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA")]
    public void Decode_RejectsMalformedOrUnknownVersionedSecrets(string input)
    {
        Assert.Throws<FormatException>(() =>
            DeviceSecretEnvelope.DecodeExternalKeyOrNull(input));
    }
}
