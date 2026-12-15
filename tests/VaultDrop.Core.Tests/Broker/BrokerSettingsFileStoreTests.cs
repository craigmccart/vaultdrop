using VaultDrop.Broker;
using VaultDrop.Core.Broker;

namespace VaultDrop.Core.Tests.Broker;

public sealed class BrokerSettingsFileStoreTests : IDisposable
{
    private readonly string _directory = Path.Combine(Path.GetTempPath(),
        $"VaultDrop-broker-settings-{Guid.NewGuid():N}");

    [Fact]
    public void SaveDurablyCreatesAndReplacesOneSettingsFile()
    {
        Directory.CreateDirectory(_directory);
        var path = Path.Combine(_directory, "broker.json");
        var store = new BrokerSettingsFileStore(path);
        var first = new BrokerSettings
        {
            OwnerSid = "S-1-5-21-1000-1001-1002-1003",
            VhdPath = @"C:\VaultDrop\first.vhdx",
            HelloPublicKeyBase64 = Convert.ToBase64String(new byte[] { 1, 2, 3 }),
        };
        var second = first with { VhdPath = @"D:\VaultDrop\second.vhdx" };

        store.Save(first);
        store.Save(second);

        Assert.Equal(second, store.Load());
        Assert.Equal(["broker.json"], Directory.GetFiles(_directory)
            .Select(Path.GetFileName).ToArray());
    }

    public void Dispose()
    {
        if (Directory.Exists(_directory)) Directory.Delete(_directory, recursive: true);
    }
}
