using System.Text;
using System.Text.Json;
using VaultDrop.Core.Engine;

namespace VaultDrop.Broker;

internal interface IWindowsVolumeEncryptionDetector
{
    Task<WindowsVolumeEncryptionState> DetectAsync(
        CancellationToken cancellationToken = default);
}

/// <summary>
/// Performs one read-only BitLocker query against the Windows volume. Failure
/// stays explicit as Unknown, because assuming protection would hide exactly
/// the physical-access risk this status is meant to surface.
/// </summary>
internal sealed class WindowsVolumeEncryptionDetector : IWindowsVolumeEncryptionDetector
{
    private readonly IProcessRunner _runner;
    private readonly string? _windowsVolume;
    private readonly string? _powerShellPath;
    private readonly TimeProvider _timeProvider;
    private readonly TimeSpan _cacheDuration;
    private readonly TimeSpan _unknownCacheDuration;
    private readonly object _cacheGate = new();
    private readonly SemaphoreSlim _refreshGate = new(1, 1);
    private bool _hasCachedValue;
    private WindowsVolumeEncryptionState _cachedValue;
    private long _cachedAt;

    public WindowsVolumeEncryptionDetector(IProcessRunner runner,
        string? windowsDirectory = null, string? powerShellPath = null,
        TimeProvider? timeProvider = null, TimeSpan? cacheDuration = null,
        TimeSpan? unknownCacheDuration = null)
    {
        _runner = runner ?? throw new ArgumentNullException(nameof(runner));
        _timeProvider = timeProvider ?? TimeProvider.System;
        _cacheDuration = cacheDuration ?? TimeSpan.FromMinutes(1);
        _unknownCacheDuration = unknownCacheDuration ?? TimeSpan.FromSeconds(10);
        if (_cacheDuration <= TimeSpan.Zero)
            throw new ArgumentOutOfRangeException(nameof(cacheDuration));
        if (_unknownCacheDuration <= TimeSpan.Zero)
            throw new ArgumentOutOfRangeException(nameof(unknownCacheDuration));
        var windowsPath = windowsDirectory
            ?? Environment.GetFolderPath(Environment.SpecialFolder.Windows);
        var volume = Path.GetPathRoot(windowsPath);
        _windowsVolume = IsDriveRoot(volume) ? volume : null;

        var systemDirectory = Environment.GetFolderPath(Environment.SpecialFolder.System);
        var defaultPowerShell = string.IsNullOrWhiteSpace(systemDirectory)
            ? null
            : Path.Combine(systemDirectory, "WindowsPowerShell", "v1.0", "powershell.exe");
        _powerShellPath = powerShellPath ?? defaultPowerShell;
    }

    public async Task<WindowsVolumeEncryptionState> DetectAsync(
        CancellationToken cancellationToken = default)
    {
        cancellationToken.ThrowIfCancellationRequested();
        if (TryGetCached(out var cached)) return cached;

        await _refreshGate.WaitAsync(cancellationToken);
        try
        {
            if (TryGetCached(out cached)) return cached;
            var detected = await QueryAsync(cancellationToken);
            StoreCached(detected);
            return detected;
        }
        finally
        {
            _refreshGate.Release();
        }
    }

    private async Task<WindowsVolumeEncryptionState> QueryAsync(
        CancellationToken cancellationToken)
    {
        if (_windowsVolume is null || string.IsNullOrWhiteSpace(_powerShellPath)
            || !Path.IsPathFullyQualified(_powerShellPath))
            return WindowsVolumeEncryptionState.Unknown;

        ProcessResult result;
        try
        {
            var script = BuildReadOnlyScript(_windowsVolume);
            var encoded = Convert.ToBase64String(Encoding.Unicode.GetBytes(script));
            result = await _runner.RunAsync(_powerShellPath,
                $"-NoProfile -NonInteractive -ExecutionPolicy Bypass -EncodedCommand {encoded}",
                ct: cancellationToken);
        }
        catch (OperationCanceledException) when (cancellationToken.IsCancellationRequested)
        {
            throw;
        }
        catch
        {
            return WindowsVolumeEncryptionState.Unknown;
        }

        if (!result.Ok) return WindowsVolumeEncryptionState.Unknown;
        try
        {
            using var document = JsonDocument.Parse(result.StdOut);
            var value = document.RootElement.GetProperty("state").GetString();
            return value switch
            {
                "Protected" => WindowsVolumeEncryptionState.Protected,
                "Unprotected" => WindowsVolumeEncryptionState.Unprotected,
                _ => WindowsVolumeEncryptionState.Unknown,
            };
        }
        catch (JsonException)
        {
            return WindowsVolumeEncryptionState.Unknown;
        }
        catch (InvalidOperationException)
        {
            return WindowsVolumeEncryptionState.Unknown;
        }
        catch (KeyNotFoundException)
        {
            return WindowsVolumeEncryptionState.Unknown;
        }
    }

    private bool TryGetCached(out WindowsVolumeEncryptionState value)
    {
        lock (_cacheGate)
        {
            if (_hasCachedValue)
            {
                var lifetime = _cachedValue == WindowsVolumeEncryptionState.Unknown
                    ? _unknownCacheDuration
                    : _cacheDuration;
                if (_timeProvider.GetElapsedTime(_cachedAt) < lifetime)
                {
                    value = _cachedValue;
                    return true;
                }
            }
        }
        value = WindowsVolumeEncryptionState.Unknown;
        return false;
    }

    private void StoreCached(WindowsVolumeEncryptionState value)
    {
        lock (_cacheGate)
        {
            _cachedValue = value;
            _cachedAt = _timeProvider.GetTimestamp();
            _hasCachedValue = true;
        }
    }

    internal static string BuildReadOnlyScript(string windowsVolume)
    {
        if (!IsDriveRoot(windowsVolume))
            throw new ArgumentException("The Windows volume must be a local drive root.",
                nameof(windowsVolume));
        var quotedVolume = "'" + windowsVolume.Replace("'", "''", StringComparison.Ordinal) + "'";
        return $@"
$ErrorActionPreference = 'Stop'
$volume = Get-BitLockerVolume -MountPoint {quotedVolume} -ErrorAction Stop
$fullyEncrypted = [string]$volume.VolumeStatus -eq 'FullyEncrypted'
$protectionOn = [string]$volume.ProtectionStatus -eq 'On'
$state = if ($fullyEncrypted -and $protectionOn) {{ 'Protected' }} else {{ 'Unprotected' }}
[pscustomobject]@{{ state = $state }} | ConvertTo-Json -Compress
";
    }

    private static bool IsDriveRoot(string? value) =>
        value is { Length: 3 } && char.IsAsciiLetter(value[0]) && value[1] == ':'
        && (value[2] == '\\' || value[2] == '/');
}
