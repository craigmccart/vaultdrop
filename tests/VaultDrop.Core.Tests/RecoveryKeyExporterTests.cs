using System.Diagnostics;
using System.Runtime.Versioning;
using System.Security.AccessControl;
using System.Security.Principal;
using VaultDrop.Core.Files;

namespace VaultDrop.Core.Tests;

[SupportedOSPlatform("windows")]
public sealed class RecoveryKeyExporterTests : IDisposable
{
    private readonly string _root = Directory.CreateTempSubdirectory("vdrecovery").FullName;
    private string? _junction;

    public void Dispose()
    {
        if (_junction is not null && Directory.Exists(_junction)) Directory.Delete(_junction);
        Directory.Delete(_root, recursive: true);
    }

    [Fact]
    public async Task ReserveOwnerOnly_CreatesAnEmptyFileThenCommitsWithTheExactAcl()
    {
        var path = Path.Combine(_root, "VaultDrop recovery.txt");

        using (var reservation = RecoveryKeyExporter.ReserveOwnerOnly(path))
        {
            Assert.True(File.Exists(path));
            Assert.Equal(0, new FileInfo(path).Length);

            await reservation.CommitAsync("fixture recovery material");
        }

        Assert.Equal("fixture recovery material", File.ReadAllText(path));
        var security = new FileInfo(path).GetAccessControl(
            AccessControlSections.Owner | AccessControlSections.Access);
        var currentUser = WindowsIdentity.GetCurrent().User;
        Assert.Equal(currentUser, security.GetOwner(typeof(SecurityIdentifier)));
        Assert.True(security.AreAccessRulesProtected);
        var rules = security.GetAccessRules(includeExplicit: true, includeInherited: true,
            targetType: typeof(SecurityIdentifier)).Cast<FileSystemAccessRule>().ToArray();
        Assert.Equal(2, rules.Length);
        Assert.DoesNotContain(rules, rule => rule.IsInherited);
        Assert.Contains(rules, rule => IsExactFullControlRule(rule, currentUser!));
        Assert.Contains(rules, rule => IsExactFullControlRule(rule,
            new SecurityIdentifier(WellKnownSidType.LocalSystemSid, null)));
    }

    [Fact]
    public void ReserveOwnerOnly_NeverOverwritesAnExistingRecoveryFile()
    {
        var path = Path.Combine(_root, "existing.txt");
        File.WriteAllText(path, "keep me");

        Assert.Throws<IOException>(() => RecoveryKeyExporter.ReserveOwnerOnly(path));

        Assert.Equal("keep me", File.ReadAllText(path));
    }

    [Fact]
    public void ReserveOwnerOnly_WhenAbandoned_RemovesTheEmptyReservation()
    {
        var path = Path.Combine(_root, "abandoned.txt");

        using (RecoveryKeyExporter.ReserveOwnerOnly(path))
            Assert.True(File.Exists(path));

        Assert.False(File.Exists(path));
    }

    [Fact]
    public void SupportsProtectedAcl_RejectsAParentDirectoryJunction()
    {
        var target = Directory.CreateDirectory(Path.Combine(_root, "target")).FullName;
        _junction = Path.Combine(_root, "recovery-link");
        CreateJunction(_junction, target);

        Assert.False(RecoveryKeyExporter.SupportsProtectedAcl(
            Path.Combine(_junction, "recovery.txt")));
    }

    private static bool IsExactFullControlRule(FileSystemAccessRule rule,
        SecurityIdentifier expectedSid) =>
        rule.IdentityReference.Equals(expectedSid)
        && rule.AccessControlType == AccessControlType.Allow
        && rule.FileSystemRights == FileSystemRights.FullControl
        && rule.InheritanceFlags == InheritanceFlags.None
        && rule.PropagationFlags == PropagationFlags.None
        && !rule.IsInherited;

    private static void CreateJunction(string link, string target)
    {
        var start = new ProcessStartInfo(
            Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.System), "cmd.exe"))
        {
            UseShellExecute = false,
            CreateNoWindow = true,
            RedirectStandardOutput = true,
            RedirectStandardError = true,
        };
        start.ArgumentList.Add("/d");
        start.ArgumentList.Add("/c");
        start.ArgumentList.Add("mklink");
        start.ArgumentList.Add("/J");
        start.ArgumentList.Add(link);
        start.ArgumentList.Add(target);
        using var process = Process.Start(start)
            ?? throw new InvalidOperationException("Could not create the test junction.");
        var output = process.StandardOutput.ReadToEnd() + process.StandardError.ReadToEnd();
        process.WaitForExit();
        Assert.True(process.ExitCode == 0, output);
    }
}
