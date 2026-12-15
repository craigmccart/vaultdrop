using VaultDrop.Core.Config;

namespace VaultDrop.Core.Tests;

public class ConfigStoreTests : IDisposable
{
    private readonly string _dir = Directory.CreateTempSubdirectory("vdtest").FullName;
    public void Dispose() => Directory.Delete(_dir, true);

    [Fact]
    public void Load_WhenNoFile_ReturnsDefaults()
    {
        var c = new ConfigStore(_dir).Load();
        Assert.Null(c.VhdPath);
        Assert.Equal(5, c.AutoLockMinutes);
        Assert.False(c.MoveInsteadOfCopy);
        Assert.True(c.MinimiseToTray);
    }

    [Fact]
    public void SaveThenLoad_RoundTrips()
    {
        var store = new ConfigStore(_dir);
        store.Save(new VaultConfig
        {
            VhdPath = @"C:\v\vault.vhdx",
            PendingRecoveryDeliveryId = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
            AutoLockMinutes = 12,
            MoveInsteadOfCopy = true,
            MinimiseToTray = false,
        });
        var c = store.Load();
        Assert.Equal(@"C:\v\vault.vhdx", c.VhdPath);
        Assert.Equal("aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
            c.PendingRecoveryDeliveryId);
        Assert.Equal(12, c.AutoLockMinutes);
        Assert.True(c.MoveInsteadOfCopy);
        Assert.False(c.MinimiseToTray);
    }

    [Fact]
    public void Load_WhenCorruptJson_ReturnsDefaults()
    {
        File.WriteAllText(Path.Combine(_dir, "config.json"), "{not json");
        Assert.Null(new ConfigStore(_dir).Load().VhdPath);
    }

    [Fact]
    public void Load_WhenCurrentConfigIsTorn_RecoversLastGoodRecoveryHandoff()
    {
        var store = new ConfigStore(_dir);
        store.Save(new VaultConfig
        {
            VhdPath = @"C:\v\vault.vhdx",
            PendingRecoveryDeliveryId = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
        });
        store.Save(new VaultConfig
        {
            VhdPath = @"C:\v\vault-v2.vhdx",
            PendingRecoveryDeliveryId = "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb",
        });
        File.WriteAllText(Path.Combine(_dir, "config.json"), "{torn");

        var recovered = store.Load();

        Assert.Equal(@"C:\v\vault.vhdx", recovered.VhdPath);
        Assert.Equal("aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
            recovered.PendingRecoveryDeliveryId);
    }

    [Theory]
    [InlineData(0, 1)]
    [InlineData(999, 60)]
    public void Load_ClampsAutoLockMinutes(int stored, int expected)
    {
        var store = new ConfigStore(_dir);
        store.Save(new VaultConfig { AutoLockMinutes = stored });
        Assert.Equal(expected, store.Load().AutoLockMinutes);
    }
}
