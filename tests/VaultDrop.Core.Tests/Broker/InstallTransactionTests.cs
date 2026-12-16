using VaultDrop.Core.Broker;
using VaultDrop.Core.Engine;

namespace VaultDrop.Core.Tests.Broker;

public sealed class InstallTransactionTests : IDisposable
{
    private readonly string _root = Directory.CreateTempSubdirectory("VaultDrop-fixture-").FullName;
    private string[] Files => new[] {"broker.bin", "app.bin", "helper.bin", "notices.txt", "shortcut.bin", "record.json" }
        .Select(file => Path.Combine(_root, file)).ToArray();
    private InstallTransaction Transaction() => new(_root, Files, _ => { });

    [Theory]
    [InlineData(0)]
    [InlineData(1)]
    [InlineData(2)]
    [InlineData(3)]
    [InlineData(4)]
    [InlineData(5)]
    [InlineData(6)]
    public void InterruptedLegacyUpgradeRestoresExactFilesAndService(int completed)
    {
        var files = Files;
        File.WriteAllText(files[0], "legacy");
        var data = Path.Combine(_root, "broker.json");
        File.WriteAllText(data, "unchanged wrapped fixture");
        Transaction().Begin(true, true, false);
        foreach (var file in files.Take(completed)) File.WriteAllText(file, "candidate");
        var stopped = false;
        var restored = false;
        Transaction().Recover(() => stopped = true, snapshot =>
        {
            Assert.True(stopped && snapshot.Service && snapshot.Running);
            Assert.False(snapshot.Registered);
            Assert.Equal("legacy", File.ReadAllText(files[0]));
            Assert.All(files.Skip(1), path => Assert.False(File.Exists(path)));
            restored = true;
        });
        Assert.True(restored);
        Assert.False(Transaction().Pending);
        Assert.Equal("unchanged wrapped fixture", File.ReadAllText(data));
    }

    [Fact]
    public void AbortedUninstallCanRecoverAgainAfterServiceFailure()
    {
        foreach (var path in Files) File.WriteAllText(path, "installed");
        Transaction().Begin(true, false, true);
        foreach (var path in Files) File.Delete(path);
        Assert.Throws<IOException>(() => Transaction().Recover(() => { }, _ => throw new IOException()));
        Assert.True(Transaction().Pending);
        Transaction().Recover(() => { }, s => Assert.True(s.Registered && s.Service && !s.Running));
        Assert.All(Files, path => Assert.Equal("installed", File.ReadAllText(path)));
        Assert.False(Transaction().Pending);
    }

    [Fact]
    public void CorruptedBackupNeverStopsServiceOrOverwritesCandidate()
    {
        File.WriteAllText(Files[0], "old");
        Transaction().Begin(true, true, true);
        File.WriteAllText(Files[0], "new");
        File.WriteAllText(Path.Combine(_root, "rollback-0.bin"), "changed");
        Assert.Throws<InvalidDataException>(() => Transaction().Recover(
            () => throw new Exception("stopped"), _ => throw new Exception("restored")));
        Assert.Equal("new", File.ReadAllText(Files[0]));
        Assert.True(Transaction().Pending);
    }

    [Fact]
    public void FreshInstallCommitsAndReinstallCannotRollBackCommittedBuild()
    {
        Transaction().Begin(false, false, false);
        foreach (var path in Files) File.WriteAllText(path, "new");
        Transaction().Commit();
        Transaction().Recover(() => throw new Exception("stopped"), _ => throw new Exception("restored"));
        Assert.All(Files, path => Assert.Equal("new", File.ReadAllText(path)));
        Assert.False(Transaction().Pending);
    }

    [Fact]
    public void SameBuildMustMatchAllThreeBinariesAndNewerBuildIsAllowed()
    {
        var installed = new InstalledBuild(new Version(1, 0, 0, 2), "broker", "app", "helper");
        installed.CheckUpgrade(installed);
        installed.CheckUpgrade(installed with { Number = new Version(1, 0, 0, 3) });
        Assert.Throws<InvalidOperationException>(() => installed.CheckUpgrade(installed with { Number = new Version(1, 0, 0, 1) }));
        Assert.Throws<InvalidOperationException>(() => installed.CheckUpgrade(installed with { SetupHash = "other" }));
        Assert.Throws<InvalidOperationException>(() => installed.CheckUpgrade(installed with { DesktopHash = "other" }));
        Assert.Throws<InvalidOperationException>(() => installed.CheckUpgrade(installed with { BrokerHash = "other" }));
    }

    [Theory]
    [InlineData(VaultState.Unlocked)]
    [InlineData(VaultState.MountedLocked)]
    [InlineData(VaultState.NoVault)]
    public void RequireConnectedDetachedVaultBeforeMaintenance(VaultState state)
    {
        var settings = new BrokerSettings { WrappedSecretBase64 = "fixture" };
        Assert.Throws<InvalidOperationException>(() => InstalledBuild.RequireSafeMaintenance(settings, state, true));
        Assert.Throws<InvalidOperationException>(() => InstalledBuild.RequireSafeMaintenance(settings, state, false));
    }

    [Fact]
    public void UninstallRefusesIncompleteRecoveryAndEnrolment()
    {
        var safe = new BrokerSettings { WrappedSecretBase64 = "fixture" };
        InstalledBuild.RequireSafeMaintenance(safe, VaultState.Locked, true);
        foreach (var pending in new[] { safe with { Provisioning = true }, safe with { Version = 2 },
            safe with { PendingRecoveryBase64 = "pending" }, safe with { PendingRecoveryDeliveryId = "pending" },
            safe with { PendingReenrolSecretBase64 = "pending" } })
            Assert.Throws<InvalidOperationException>(() =>
                InstalledBuild.RequireSafeMaintenance(pending, VaultState.Locked, true));
    }

    [Fact]
    public void EngineOnlyResolvesKnownSystemToolsByName()
    {
        Assert.Equal(Path.Combine(Environment.SystemDirectory, "diskpart.exe"), ProcessRunner.ResolveExecutable("diskpart.exe"));
        Assert.Equal(Path.Combine(Environment.SystemDirectory, @"WindowsPowerShell\v1.0\powershell.exe"),
            ProcessRunner.ResolveExecutable("powershell.exe"));
        Assert.Throws<ArgumentException>(() => ProcessRunner.ResolveExecutable("relative.exe"));
    }

    public void Dispose() => Directory.Delete(_root, true);
}
