using System.Text;
using VaultDrop.Broker;
using VaultDrop.Core.Engine;

namespace VaultDrop.Core.Tests.Broker;

public sealed class WindowsVolumeEncryptionDetectorTests
{
    private sealed class RecordingRunner(ProcessResult result) : IProcessRunner
    {
        public ProcessResult Result { get; set; } = result;
        public int Calls { get; private set; }
        public string? FileName { get; private set; }
        public string? Arguments { get; private set; }
        public string? Stdin { get; private set; }

        public Task<ProcessResult> RunAsync(string fileName, string arguments,
            string? stdin = null, CancellationToken ct = default)
        {
            Calls++;
            FileName = fileName;
            Arguments = arguments;
            Stdin = stdin;
            return Task.FromResult(Result);
        }
    }

    private sealed class ManualTimeProvider : TimeProvider
    {
        private long _timestamp;
        public override long TimestampFrequency => TimeSpan.TicksPerSecond;
        public override long GetTimestamp() => _timestamp;
        public void Advance(TimeSpan duration) => _timestamp += duration.Ticks;
    }

    private sealed class BlockingRunner : IProcessRunner
    {
        private readonly TaskCompletionSource _release = new(
            TaskCreationOptions.RunContinuationsAsynchronously);
        public TaskCompletionSource Started { get; } = new(
            TaskCreationOptions.RunContinuationsAsynchronously);
        public int Calls;

        public async Task<ProcessResult> RunAsync(string fileName, string arguments,
            string? stdin = null, CancellationToken ct = default)
        {
            Interlocked.Increment(ref Calls);
            Started.TrySetResult();
            await _release.Task.WaitAsync(ct);
            return new ProcessResult(0, "{\"state\":\"Protected\"}", "");
        }

        public void Release() => _release.TrySetResult();
    }

    [Theory]
    [InlineData("Protected", WindowsVolumeEncryptionState.Protected)]
    [InlineData("Unprotected", WindowsVolumeEncryptionState.Unprotected)]
    public async Task DetectAsync_ReportsTheReadOnlyQueryResult(string state,
        WindowsVolumeEncryptionState expected)
    {
        var runner = new RecordingRunner(new ProcessResult(
            0, $"{{\"state\":\"{state}\"}}", ""));
        var detector = NewDetector(runner);

        var actual = await detector.DetectAsync();

        Assert.Equal(expected, actual);
        Assert.Equal(@"C:\Windows\System32\WindowsPowerShell\v1.0\powershell.exe",
            runner.FileName);
        Assert.Null(runner.Stdin);
        var script = Decode(runner.Arguments!);
        Assert.Contains("Get-BitLockerVolume", script, StringComparison.Ordinal);
        Assert.DoesNotContain("Enable-BitLocker", script, StringComparison.OrdinalIgnoreCase);
        Assert.DoesNotContain("Disable-BitLocker", script, StringComparison.OrdinalIgnoreCase);
        Assert.DoesNotContain("manage-bde", script, StringComparison.OrdinalIgnoreCase);
    }

    [Theory]
    [InlineData(1, "", "query failed")]
    [InlineData(0, "not json", "")]
    [InlineData(0, "{\"state\":\"Unexpected\"}", "")]
    public async Task DetectAsync_WhenTheQueryCannotBeTrusted_ReturnsUnknown(
        int exitCode, string stdout, string stderr)
    {
        var detector = NewDetector(new RecordingRunner(
            new ProcessResult(exitCode, stdout, stderr)));

        var actual = await detector.DetectAsync();

        Assert.Equal(WindowsVolumeEncryptionState.Unknown, actual);
    }

    [Fact]
    public void BuildReadOnlyScript_RejectsAnythingExceptALocalDriveRoot()
    {
        Assert.Throws<ArgumentException>(() =>
            WindowsVolumeEncryptionDetector.BuildReadOnlyScript(@"\\server\share\"));
        Assert.Throws<ArgumentException>(() =>
            WindowsVolumeEncryptionDetector.BuildReadOnlyScript(@"C:\Windows"));
    }

    [Fact]
    public async Task DetectAsync_CachesKnownStateForOneMinute()
    {
        var clock = new ManualTimeProvider();
        var runner = new RecordingRunner(new ProcessResult(
            0, "{\"state\":\"Protected\"}", ""));
        var detector = NewDetector(runner, clock);

        Assert.Equal(WindowsVolumeEncryptionState.Protected,
            await detector.DetectAsync());
        clock.Advance(TimeSpan.FromSeconds(59));
        Assert.Equal(WindowsVolumeEncryptionState.Protected,
            await detector.DetectAsync());
        Assert.Equal(1, runner.Calls);

        clock.Advance(TimeSpan.FromSeconds(2));
        Assert.Equal(WindowsVolumeEncryptionState.Protected,
            await detector.DetectAsync());
        Assert.Equal(2, runner.Calls);
    }

    [Fact]
    public async Task DetectAsync_CachesUnknownOnlyBriefly()
    {
        var clock = new ManualTimeProvider();
        var runner = new RecordingRunner(new ProcessResult(1, "", "unavailable"));
        var detector = NewDetector(runner, clock);

        Assert.Equal(WindowsVolumeEncryptionState.Unknown,
            await detector.DetectAsync());
        runner.Result = new ProcessResult(0, "{\"state\":\"Protected\"}", "");
        clock.Advance(TimeSpan.FromSeconds(9));
        Assert.Equal(WindowsVolumeEncryptionState.Unknown,
            await detector.DetectAsync());
        Assert.Equal(1, runner.Calls);

        clock.Advance(TimeSpan.FromSeconds(2));
        Assert.Equal(WindowsVolumeEncryptionState.Protected,
            await detector.DetectAsync());
        Assert.Equal(2, runner.Calls);
    }

    [Fact]
    public async Task DetectAsync_ConcurrentPollsShareOneReadOnlyQuery()
    {
        var runner = new BlockingRunner();
        var detector = NewDetector(runner);
        var requests = Enumerable.Range(0, 8)
            .Select(_ => detector.DetectAsync())
            .ToArray();

        await runner.Started.Task;
        runner.Release();
        var results = await Task.WhenAll(requests);

        Assert.All(results, state =>
            Assert.Equal(WindowsVolumeEncryptionState.Protected, state));
        Assert.Equal(1, runner.Calls);
    }

    private static WindowsVolumeEncryptionDetector NewDetector(IProcessRunner runner,
        TimeProvider? timeProvider = null) =>
        new(runner, @"C:\Windows",
            @"C:\Windows\System32\WindowsPowerShell\v1.0\powershell.exe",
            timeProvider);

    private static string Decode(string arguments)
    {
        const string marker = "-EncodedCommand ";
        var offset = arguments.IndexOf(marker, StringComparison.Ordinal);
        Assert.True(offset >= 0);
        return Encoding.Unicode.GetString(Convert.FromBase64String(
            arguments[(offset + marker.Length)..]));
    }
}
