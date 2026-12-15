using VaultDrop.Core.Broker;

namespace VaultDrop.Core.Tests.Broker;

public sealed class VaultPathPolicyTests : IDisposable
{
    private readonly string _root = Directory.CreateTempSubdirectory("vdpath").FullName;

    public void Dispose() => Directory.Delete(_root, recursive: true);

    [Theory]
    [InlineData(@"\\?\C:\VaultDrop\vault.vhdx")]
    [InlineData(@"\\.\C:\VaultDrop\vault.vhdx")]
    [InlineData(@"\\server\share\vault.vhdx")]
    [InlineData("C:\\VaultDrop\\safe\"\r\nclean.vhdx")]
    [InlineData(@"C:\VaultDrop\vault.vhdx:stream")]
    [InlineData(@"C:\VaultDrop\CON.vhdx")]
    public void Validate_RejectsDeviceNetworkCommandAndReservedPaths(string path)
    {
        Assert.Throws<ArgumentException>(() => VaultPathPolicy.Validate(path));
    }

    [Fact]
    public void Validate_RejectsAnExistingReparsePointInTheParentChain()
    {
        var target = Directory.CreateTempSubdirectory("vdtarget");
        try
        {
            var link = Path.Combine(_root, "redirected");
            Directory.CreateSymbolicLink(link, target.FullName);

            Assert.Throws<ArgumentException>(() =>
                VaultPathPolicy.Validate(Path.Combine(link, "vault.vhdx")));
        }
        finally { target.Delete(recursive: true); }
    }

    [Fact]
    public void Validate_NormalisesAnOrdinaryLocalVhdxPath()
    {
        var path = Path.Combine(_root, "Vault", "vault.vhdx");

        Assert.Equal(Path.GetFullPath(path), VaultPathPolicy.Validate(path));
    }

    [Theory]
    [InlineData(DriveType.Network, @"\Device\Mup\server\share", false)]
    [InlineData(DriveType.Fixed, @"\??\C:\user-controlled-subst", false)]
    [InlineData(DriveType.Fixed, @"\Device\HarddiskVolume3", true)]
    [InlineData(DriveType.Removable, @"\Device\HarddiskVolume9", true)]
    public void LocalDriveValidation_RejectsNetworkAndSubstitutedRoots(
        DriveType driveType, string deviceTarget, bool expected)
    {
        Assert.Equal(expected, VaultPathPolicy.IsSupportedLocalDrive(driveType, deviceTarget));
    }
}
