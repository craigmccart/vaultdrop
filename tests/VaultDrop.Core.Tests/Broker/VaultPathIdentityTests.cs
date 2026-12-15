using VaultDrop.Core.Broker;
using System.Runtime.Versioning;

namespace VaultDrop.Core.Tests.Broker;

[SupportedOSPlatform("windows")]
public sealed class VaultPathIdentityTests
{
    [Fact]
    public void CaptureAndResolve_UsesTheVolumeIdentityInsteadOfOnlyTheDriveLetter()
    {
        var path = Path.Combine(Path.GetTempPath(), "VaultDrop identity", "vault.vhdx");

        var identity = VaultPathIdentity.Capture(path);

        Assert.NotNull(identity);
        Assert.StartsWith(@"\\?\Volume{", identity.VolumeGuidPath, StringComparison.OrdinalIgnoreCase);
        Assert.EndsWith("vault.vhdx", identity.RelativePath, StringComparison.OrdinalIgnoreCase);
        Assert.Equal(Path.GetFullPath(path), VaultPathIdentity.Resolve(path,
            identity.VolumeGuidPath, identity.RelativePath), ignoreCase: true);
    }

    [Theory]
    [InlineData(@"\\?\Volume{00000000-0000-0000-0000-000000000000}\", @"..\vault.vhdx")]
    [InlineData(@"not-a-volume", @"folder\vault.vhdx")]
    [InlineData(@"\\?\Volume{00000000-0000-0000-0000-000000000000}\", @"C:\vault.vhdx")]
    public void StoredIdentityValidation_RejectsUnsafeValues(string volume, string relative)
    {
        Assert.False(VaultPathIdentity.IsValid(volume, relative));
    }

    [Fact]
    public void Resolve_LegacyPathWithoutVolumeIdentity_IsStillRevalidated()
    {
        var target = Directory.CreateTempSubdirectory("vdidentity-target");
        var root = Directory.CreateTempSubdirectory("vdidentity-root");
        try
        {
            var link = Path.Combine(root.FullName, "redirected");
            Directory.CreateSymbolicLink(link, target.FullName);

            var resolved = VaultPathIdentity.Resolve(
                Path.Combine(link, "vault.vhdx"), volumeGuidPath: null, relativePath: null);

            Assert.Null(resolved);
        }
        finally
        {
            root.Delete(recursive: true);
            target.Delete(recursive: true);
        }
    }
}
