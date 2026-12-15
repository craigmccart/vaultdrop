using System.Runtime.Versioning;
using VaultDrop.Core.Broker;
using VaultDrop.Core.Engine;

namespace VaultDrop.Core.Tests.Broker;

[SupportedOSPlatform("windows")]
public sealed class VaultPathLeaseTests
{
    [Fact]
    public void Acquire_BlocksContainerAndParentReplacementUntilDisposed()
    {
        var root = Directory.CreateTempSubdirectory("vdlease-");
        var parent = Directory.CreateDirectory(Path.Combine(root.FullName, "vault-folder"));
        var vault = Path.Combine(parent.FullName, "vault.vhdx");
        var renamedVault = Path.Combine(parent.FullName, "renamed.vhdx");
        var renamedParent = Path.Combine(root.FullName, "renamed-folder");
        File.WriteAllText(vault, "fixture");

        try
        {
            var lease = VaultPathLease.Acquire(vault, requireExistingFile: true);
            try
            {
                Assert.NotNull(Record.Exception(() => File.Move(vault, renamedVault)));
                Assert.NotNull(Record.Exception(() => Directory.Move(parent.FullName, renamedParent)));
                Assert.NotNull(Record.Exception(() => Directory.Move(
                    root.FullName, root.FullName + "-renamed")));
            }
            finally { lease.Dispose(); }

            File.Move(vault, renamedVault);
            Directory.Move(parent.FullName, renamedParent);
        }
        finally
        {
            if (Directory.Exists(root.FullName)) root.Delete(recursive: true);
        }
    }

    [Fact]
    public void Acquire_RejectsAReparsePointInThePinnedPath()
    {
        var root = Directory.CreateTempSubdirectory("vdlease-root-");
        var target = Directory.CreateTempSubdirectory("vdlease-target-");
        try
        {
            var link = Path.Combine(root.FullName, "redirected");
            Directory.CreateSymbolicLink(link, target.FullName);

            Assert.ThrowsAny<ArgumentException>(() => VaultPathLease.Acquire(
                Path.Combine(link, "vault.vhdx"), requireExistingFile: false));
        }
        finally
        {
            root.Delete(recursive: true);
            target.Delete(recursive: true);
        }
    }

    [Fact]
    public void Acquire_RequiresTheContainerWhenRequested()
    {
        var root = Directory.CreateTempSubdirectory("vdlease-missing-");
        try
        {
            var missing = Path.Combine(root.FullName, "vault.vhdx");

            Assert.Throws<VaultOperationException>(() =>
                VaultPathLease.Acquire(missing, requireExistingFile: true));
        }
        finally { root.Delete(recursive: true); }
    }

    [Fact]
    public void VerifyFileIdentity_RejectsAReplacementAtTheEnrolledName()
    {
        var root = Directory.CreateTempSubdirectory("vdlease-identity-");
        var vault = Path.Combine(root.FullName, "vault.vhdx");
        var original = Path.Combine(root.FullName, "original.vhdx");
        File.WriteAllText(vault, "original");
        try
        {
            var lease = VaultPathLease.Acquire(vault, requireExistingFile: true);
            lease.Dispose();
            File.Move(vault, original);
            File.WriteAllText(vault, "replacement");

            Assert.Throws<VaultOperationException>(lease.VerifyFileIdentity);
        }
        finally { root.Delete(recursive: true); }
    }
}
