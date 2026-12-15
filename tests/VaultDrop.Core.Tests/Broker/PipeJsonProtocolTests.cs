using System.Buffers.Binary;
using VaultDrop.Core.Broker;
using VaultDrop.Core.Engine;

namespace VaultDrop.Core.Tests.Broker;

public sealed class PipeJsonProtocolTests
{
    private sealed record Sample(string Command, int Number);

    [Fact]
    public async Task RoundTripsOneLengthPrefixedJsonMessage()
    {
        await using var stream = new MemoryStream();
        await PipeJsonProtocol.WriteAsync(stream, new Sample("status", 7));
        stream.Position = 0;

        var result = await PipeJsonProtocol.ReadAsync<Sample>(stream);

        Assert.Equal(new Sample("status", 7), result);
    }

    [Fact]
    public async Task RejectsOversizePayloadBeforeAllocatingIt()
    {
        var header = new byte[4];
        BinaryPrimitives.WriteInt32LittleEndian(header,
            PipeJsonProtocol.MaximumPayloadBytes + 1);
        await using var stream = new MemoryStream(header);

        var ex = await Assert.ThrowsAsync<BrokerProtocolException>(
            () => PipeJsonProtocol.ReadAsync<Sample>(stream));

        Assert.Equal(BrokerErrorCodes.InvalidRequest, ex.Code);
    }

    [Fact]
    public async Task RejectsTrailingOrUnknownJsonFields()
    {
        var json = System.Text.Encoding.UTF8.GetBytes("{\"command\":\"status\",\"number\":7,\"surprise\":true}");
        await using var stream = new MemoryStream();
        var header = new byte[4];
        BinaryPrimitives.WriteInt32LittleEndian(header, json.Length);
        await stream.WriteAsync(header);
        await stream.WriteAsync(json);
        stream.Position = 0;

        await Assert.ThrowsAsync<BrokerProtocolException>(
            () => PipeJsonProtocol.ReadAsync<Sample>(stream));
    }

    [Fact]
    public async Task RoundTripsHostProtectionFactsInBrokerStatus()
    {
        var expected = new VaultStatus(
            VaultState.Locked,
            null,
            null,
            @"D:\vault.vhdx",
            MachineSecretProtectionProvider.Software,
            WindowsVolumeEncryptionState.Unprotected);
        await using var stream = new MemoryStream();

        await PipeJsonProtocol.WriteAsync(stream, expected);
        stream.Position = 0;
        var actual = await PipeJsonProtocol.ReadAsync<VaultStatus>(stream);

        Assert.Equal(expected, actual);
    }
}
