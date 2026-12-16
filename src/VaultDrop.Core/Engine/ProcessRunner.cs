using System.Diagnostics;

namespace VaultDrop.Core.Engine;

public sealed class ProcessRunner : IProcessRunner
{
    internal static string ResolveExecutable(string name) => name.ToLowerInvariant() switch
    {
        "powershell.exe" => Path.Combine(Environment.SystemDirectory, @"WindowsPowerShell\v1.0\powershell.exe"),
        "diskpart.exe" => Path.Combine(Environment.SystemDirectory, "diskpart.exe"),
        _ when Path.IsPathFullyQualified(name) => name,
        _ => throw new ArgumentException("The process requires an absolute executable path.", nameof(name)),
    };

    public async Task<ProcessResult> RunAsync(string fileName, string arguments, string? stdin = null, CancellationToken ct = default)
    {
        var psi = new ProcessStartInfo(ResolveExecutable(fileName), arguments)
        {
            CreateNoWindow = true,
            UseShellExecute = false,
            RedirectStandardInput = stdin is not null,
            RedirectStandardOutput = true,
            RedirectStandardError = true,
        };
        using var p = Process.Start(psi) ?? throw new InvalidOperationException($"Failed to start {fileName}");
        using var cancellationRegistration = ct.Register(() => TryTerminate(p));
        try
        {
            if (stdin is not null)
            {
                await p.StandardInput.WriteLineAsync(stdin.AsMemory(), ct);
                p.StandardInput.Close();
            }
            var stdout = p.StandardOutput.ReadToEndAsync(ct);
            var stderr = p.StandardError.ReadToEndAsync(ct);
            await p.WaitForExitAsync(ct);
            return new ProcessResult(p.ExitCode, await stdout, await stderr);
        }
        catch (OperationCanceledException) when (ct.IsCancellationRequested)
        {
            TryTerminate(p);
            using var cleanupTimeout = new CancellationTokenSource(TimeSpan.FromSeconds(5));
            try { await p.WaitForExitAsync(cleanupTimeout.Token); }
            catch (OperationCanceledException) { }
            throw;
        }
    }

    public async Task<ProcessResult> RunBinaryAsync(string fileName, string arguments,
        ReadOnlyMemory<byte> stdin, CancellationToken ct = default)
    {
        var psi = new ProcessStartInfo(ResolveExecutable(fileName), arguments)
        {
            CreateNoWindow = true,
            UseShellExecute = false,
            RedirectStandardInput = true,
            RedirectStandardOutput = true,
            RedirectStandardError = true,
        };
        using var p = Process.Start(psi) ?? throw new InvalidOperationException($"Failed to start {fileName}");
        using var cancellationRegistration = ct.Register(() => TryTerminate(p));
        try
        {
            await p.StandardInput.BaseStream.WriteAsync(stdin, ct);
            await p.StandardInput.BaseStream.FlushAsync(ct);
            p.StandardInput.Close();
            var stdout = p.StandardOutput.ReadToEndAsync(ct);
            var stderr = p.StandardError.ReadToEndAsync(ct);
            await p.WaitForExitAsync(ct);
            return new ProcessResult(p.ExitCode, await stdout, await stderr);
        }
        catch (OperationCanceledException) when (ct.IsCancellationRequested)
        {
            TryTerminate(p);
            using var cleanupTimeout = new CancellationTokenSource(TimeSpan.FromSeconds(5));
            try { await p.WaitForExitAsync(cleanupTimeout.Token); }
            catch (OperationCanceledException) { }
            throw;
        }
    }

    private static void TryTerminate(Process process)
    {
        try
        {
            if (!process.HasExited) process.Kill(entireProcessTree: true);
        }
        catch (Exception ex) when (ex is InvalidOperationException or NotSupportedException
        or System.ComponentModel.Win32Exception)
        { }
    }
}
