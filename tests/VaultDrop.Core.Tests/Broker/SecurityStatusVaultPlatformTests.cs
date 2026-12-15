using VaultDrop.Broker;
using VaultDrop.Core.Broker;
using VaultDrop.Core.Engine;

namespace VaultDrop.Core.Tests.Broker;

public sealed class SecurityStatusVaultPlatformTests
{
    private sealed class FakePlatform(VaultStatus status) : IBrokerVaultPlatform
    {
        public int VerifyExistingEnrolmentCalls { get; private set; }

        public Task<VaultStatus> GetStatusAsync(CancellationToken cancellationToken = default) =>
            Task.FromResult(status);

        public Task<PlatformCreateResult> CreateAsync(int sizeMb, ReadOnlyMemory<char> secret,
            IProgress<string>? progress = null, CancellationToken cancellationToken = default) =>
            Task.FromResult(new PlatformCreateResult("recovery", null));

        public Task<PlatformCreateResult> ResumeCreateAsync(ReadOnlyMemory<char> secret,
            CancellationToken cancellationToken = default) =>
            Task.FromResult(new PlatformCreateResult("recovery", null));

        public Task<string> EnrolExistingAsync(string recoveryPassword,
            ReadOnlyMemory<char> secret, CancellationToken cancellationToken = default) =>
            Task.FromResult("{11111111-1111-1111-1111-111111111111}");

        public Task<string?> VerifyExistingEnrolmentAsync(string recoveryPassword,
            ReadOnlyMemory<char> secret, CancellationToken cancellationToken = default)
        {
            VerifyExistingEnrolmentCalls++;
            return Task.FromResult<string?>(null);
        }

        public Task UnlockAsync(ReadOnlyMemory<char> secret,
            CancellationToken cancellationToken = default) => Task.CompletedTask;

        public Task UnlockWithRecoveryAsync(string recoveryPassword,
            CancellationToken cancellationToken = default) => Task.CompletedTask;

        public Task LockAsync(CancellationToken cancellationToken = default) => Task.CompletedTask;
    }

    private sealed class FakeDetector(WindowsVolumeEncryptionState result,
        Exception? failure = null) : IWindowsVolumeEncryptionDetector
    {
        public Task<WindowsVolumeEncryptionState> DetectAsync(
            CancellationToken cancellationToken = default) => failure is null
            ? Task.FromResult(result)
            : Task.FromException<WindowsVolumeEncryptionState>(failure);
    }

    [Fact]
    public async Task GetStatusAsync_EnrichesStatusWithStoredProviderAndWindowsProtection()
    {
        var inner = new FakePlatform(new VaultStatus(
            VaultState.Locked, null, null, @"D:\vault.vhdx"));
        var platform = new SecurityStatusVaultPlatform(
            inner,
            () => MachineSecretProtectionProvider.Software,
            new FakeDetector(WindowsVolumeEncryptionState.Unprotected));

        var status = await platform.GetStatusAsync();

        Assert.Equal(MachineSecretProtectionProvider.Software,
            status.MachineSecretProtection);
        Assert.Equal(WindowsVolumeEncryptionState.Unprotected,
            status.WindowsVolumeEncryption);
        Assert.Equal(@"D:\vault.vhdx", status.VaultPath);
    }

    [Fact]
    public async Task GetStatusAsync_WhenSecurityDetectionFails_ReportsUnknown()
    {
        var platform = new SecurityStatusVaultPlatform(
            new FakePlatform(new VaultStatus(VaultState.Locked, null, null)),
            () => throw new InvalidDataException("bad envelope"),
            new FakeDetector(WindowsVolumeEncryptionState.Protected,
                new InvalidOperationException("query unavailable")));

        var status = await platform.GetStatusAsync();

        Assert.Null(status.MachineSecretProtection);
        Assert.Equal(WindowsVolumeEncryptionState.Unknown,
            status.WindowsVolumeEncryption);
    }

    [Fact]
    public async Task VerifyExistingEnrolmentAsync_DelegatesToTheProductionPlatform()
    {
        var inner = new FakePlatform(new VaultStatus(VaultState.Locked, null, null));
        var platform = new SecurityStatusVaultPlatform(
            inner,
            () => MachineSecretProtectionProvider.Tpm,
            new FakeDetector(WindowsVolumeEncryptionState.Protected));

        await platform.VerifyExistingEnrolmentAsync(
            "111111-222222-333333-444444-555555-666666-777777-888888",
            new string('A', 64).AsMemory());

        Assert.Equal(1, inner.VerifyExistingEnrolmentCalls);
    }
}
