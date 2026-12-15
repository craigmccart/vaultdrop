using System.Diagnostics;
using System.Runtime.InteropServices;
using Microsoft.Win32.SafeHandles;
using VaultDrop.Core.Broker;

namespace VaultDrop.Core.Tests.Broker;

public sealed class SecureInstallPathTests : IDisposable
{
    private const uint FileListDirectory = 0x00000001;
    private const uint FileFlagBackupSemantics = 0x02000000;
    private readonly string _directory = Directory.CreateTempSubdirectory("vdpath").FullName;
    private string? _junction;

    public void Dispose()
    {
        if (_junction is not null && Directory.Exists(_junction)) Directory.Delete(_junction);
        Directory.Delete(_directory, recursive: true);
    }

    [Fact]
    public void EnsureNoReparsePoints_RejectsAParentDirectoryJunction()
    {
        var target = Directory.CreateDirectory(Path.Combine(_directory, "target")).FullName;
        File.WriteAllText(Path.Combine(target, "payload.exe"), "payload");
        _junction = Path.Combine(_directory, "payload-link");
        CreateJunction(_junction, target);

        Assert.Throws<UnauthorizedAccessException>(() =>
            SecureInstallPath.EnsureNoReparsePoints(Path.Combine(_junction, "payload.exe")));
    }

    [Fact]
    public void EnsureNoReparsePoints_AllowsAMissingLeafUnderOrdinaryDirectories()
    {
        var ordinary = Directory.CreateDirectory(Path.Combine(_directory, "ordinary")).FullName;

        SecureInstallPath.EnsureNoReparsePoints(Path.Combine(ordinary, "new-payload.exe"));
    }

    [Fact]
    public void LockDirectory_PreventsTheStagingPathBeingReplacedBeforeLaunch()
    {
        var staging = Directory.CreateDirectory(Path.Combine(_directory, "staging")).FullName;
        var replacement = Path.Combine(_directory, "replacement");

        using var directoryLock = SecureInstallPath.LockDirectory(staging);

        Assert.ThrowsAny<IOException>(() => Directory.Move(staging, replacement));
    }

    [Fact]
    public void LockDirectory_AllowsShellExecuteWithTheLockedWorkingDirectory()
    {
        var staging = Directory.CreateDirectory(Path.Combine(_directory, "launch-stage")).FullName;
        var executable = Path.Combine(
            Environment.GetFolderPath(Environment.SpecialFolder.System), "whoami.exe");
        var start = new ProcessStartInfo(executable)
        {
            UseShellExecute = true,
            WorkingDirectory = staging,
        };

        using var directoryLock = SecureInstallPath.LockDirectory(staging);
        using var process = Process.Start(start);

        Assert.NotNull(process);
        Assert.True(process.WaitForExit(5_000), "the child process did not exit");
        Assert.Equal(0, process.ExitCode);
    }

    [Fact]
    public void LockDirectory_AllowsAnIndependentReadResolverWithoutDeleteSharing()
    {
        var staging = Directory.CreateDirectory(Path.Combine(_directory, "resolver-stage")).FullName;

        using var directoryLock = SecureInstallPath.LockDirectory(staging);
        using var resolverHandle = CreateFile(staging, FileListDirectory,
            FileShare.Read | FileShare.Write, IntPtr.Zero, FileMode.Open,
            FileFlagBackupSemantics, IntPtr.Zero);
        var error = resolverHandle.IsInvalid ? Marshal.GetLastWin32Error() : 0;

        Assert.False(resolverHandle.IsInvalid,
            $"an independent resolver could not open the locked directory (Windows error {error})");
    }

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
        using var process = Process.Start(start) ?? throw new InvalidOperationException("Could not create test junction.");
        var output = process.StandardOutput.ReadToEnd() + process.StandardError.ReadToEnd();
        process.WaitForExit();
        Assert.True(process.ExitCode == 0, output);
    }

    [DllImport("kernel32.dll", EntryPoint = "CreateFileW", CharSet = CharSet.Unicode,
        SetLastError = true)]
    private static extern SafeFileHandle CreateFile(
        string fileName,
        uint desiredAccess,
        FileShare shareMode,
        IntPtr securityAttributes,
        FileMode creationDisposition,
        uint flagsAndAttributes,
        IntPtr templateFile);
}
