using VaultDrop.Core.Engine;

namespace VaultDrop.Core.Tests;

public class ProcessRunnerTests
{
    private static string Enc(string script) =>
        Convert.ToBase64String(System.Text.Encoding.Unicode.GetBytes(script));

    [Fact]
    public async Task RunAsync_CapturesStdOutAndExitCode()
    {
        var r = await new ProcessRunner().RunAsync("powershell.exe",
            $"-NoProfile -NonInteractive -EncodedCommand {Enc("Write-Output 'hello'")}");
        Assert.True(r.Ok);
        Assert.Equal("hello", r.StdOut.Trim());
    }

    [Fact]
    public async Task RunAsync_PassesStdin()
    {
        var r = await new ProcessRunner().RunAsync("powershell.exe",
            $"-NoProfile -NonInteractive -EncodedCommand {Enc("$x=[Console]::In.ReadLine(); Write-Output \"got:$x\"")}",
            stdin: "secret123");
        Assert.Equal("got:secret123", r.StdOut.Trim());
    }

    [Fact]
    public async Task RunBinaryAsync_PassesEveryByteWithoutTextEncoding()
    {
        byte[] input = [0x00, 0x0A, 0x0D, 0x80, 0xFF];
        const string reader = "$stream=[Console]::OpenStandardInput(); " +
                              "$bytes=[Collections.Generic.List[byte]]::new(); " +
                              "while (($next=$stream.ReadByte()) -ne -1) { $bytes.Add([byte]$next) }; " +
                              "[BitConverter]::ToString($bytes.ToArray()).Replace('-','')";

        var result = await new ProcessRunner().RunBinaryAsync("powershell.exe",
            $"-NoProfile -NonInteractive -EncodedCommand {Enc(reader)}", input);

        Assert.True(result.Ok, result.StdErr);
        Assert.Equal("000A0D80FF", result.StdOut.Trim());
    }

    [Fact]
    public async Task RunAsync_CapturesStdErrAndFailure()
    {
        var r = await new ProcessRunner().RunAsync("powershell.exe",
            $"-NoProfile -NonInteractive -EncodedCommand {Enc("Write-Error 'boom'; exit 3")}");
        Assert.False(r.Ok);
        Assert.Equal(3, r.ExitCode);
        Assert.Contains("boom", r.StdErr);
    }

    [Fact]
    public async Task RunAsync_CancellationTerminatesTheEntireChildProcessTree()
    {
        var pidFile = Path.Combine(Path.GetTempPath(), $"VaultDrop-runner-{Guid.NewGuid():N}.pid");
        var childScript = Enc("Start-Sleep -Seconds 60");
        var script = $"$child = Start-Process powershell.exe -WindowStyle Hidden -PassThru " +
                     $"-ArgumentList '-NoProfile','-NonInteractive','-EncodedCommand','{childScript}'; " +
                     $"Set-Content -LiteralPath '{pidFile.Replace("'", "''")}' -Value \"$PID,$($child.Id)\"; " +
                     "Start-Sleep -Seconds 60";
        using var cancellation = new CancellationTokenSource();
        int[] processIds = [];
        try
        {
            var running = new ProcessRunner().RunAsync("powershell.exe",
                $"-NoProfile -NonInteractive -EncodedCommand {Enc(script)}", ct: cancellation.Token);
            for (var attempt = 0; attempt < 100 && !File.Exists(pidFile); attempt++)
                await Task.Delay(50);
            Assert.True(File.Exists(pidFile), "the test child did not start in time");
            processIds = (await File.ReadAllTextAsync(pidFile)).Trim()
                .Split(',').Select(int.Parse).ToArray();
            Assert.Equal(2, processIds.Length);
            cancellation.Cancel();
            await Assert.ThrowsAnyAsync<OperationCanceledException>(() => running);

            foreach (var processId in processIds)
            {
                var exited = SpinWait.SpinUntil(() =>
                {
                    try { return System.Diagnostics.Process.GetProcessById(processId).HasExited; }
                    catch (ArgumentException) { return true; }
                }, TimeSpan.FromSeconds(5));

                Assert.True(exited, $"cancelled process {processId} must not keep running");
            }
        }
        finally
        {
            if (processIds.Length == 0 && File.Exists(pidFile))
                processIds = (await File.ReadAllTextAsync(pidFile)).Trim()
                    .Split(',').Select(int.Parse).ToArray();
            foreach (var processId in processIds)
            {
                try { System.Diagnostics.Process.GetProcessById(processId).Kill(entireProcessTree: true); }
                catch (Exception ex) when (ex is ArgumentException or InvalidOperationException) { }
            }
            File.Delete(pidFile);
        }
    }
}
