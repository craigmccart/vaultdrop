using System.Text;
using VaultDrop.Core.Broker;
using VaultDrop.Core.Engine;

namespace VaultDrop.Core.Tests.Broker;

internal sealed class AlreadyOpenRecoveryRunner(string validRecoveryPassword) : IProcessRunner
{
    private bool _attached = true;

    public bool IsUnlocked { get; private set; } = true;
    public List<string> Operations { get; } = [];

    public Task<ProcessResult> RunAsync(string fileName, string arguments,
        string? stdin = null, CancellationToken ct = default)
    {
        var script = Decode(arguments);
        if (script.Contains("Dismount-DiskImage", StringComparison.Ordinal))
        {
            Operations.Add(script.Contains("Lock-BitLocker", StringComparison.Ordinal)
                ? "lock"
                : "detach");
            _attached = false;
            IsUnlocked = false;
            return Ok("{\"ok\":true}");
        }
        if (script.Contains("Mount-DiskImage", StringComparison.Ordinal))
        {
            Operations.Add("mount");
            _attached = true;
            return Ok(IsUnlocked
                ? "{\"mountPoint\":\"\\\\?\\\\Volume{11111111-1111-1111-1111-111111111111}\\\\\",\"drive\":\"V:\"}"
                : "{\"mountPoint\":\"\\\\?\\\\Volume{11111111-1111-1111-1111-111111111111}\\\\\",\"drive\":null}");
        }
        if (script.Contains("Unlock-BitLocker", StringComparison.Ordinal)
            && script.Contains("-RecoveryPassword", StringComparison.Ordinal))
        {
            Operations.Add($"prove-recovery:{stdin}");
            if (IsUnlocked) return Ok("{\"ok\":true,\"alreadyUnlocked\":true}");
            if (!string.Equals(stdin, validRecoveryPassword, StringComparison.Ordinal))
                return Task.FromResult(new ProcessResult(1, "", "The recovery password is incorrect."));
            IsUnlocked = true;
            return Ok("{\"ok\":true}");
        }
        if (script.Contains("Get-DiskImage", StringComparison.Ordinal)
            && script.Contains("Get-BitLockerVolume", StringComparison.Ordinal))
        {
            Operations.Add("status");
            if (!_attached) return Ok("{\"state\":\"Locked\",\"drive\":null}");
            return Ok(IsUnlocked
                ? "{\"state\":\"Unlocked\",\"drive\":\"V:\"}"
                : "{\"state\":\"MountedLocked\",\"drive\":null}");
        }
        if (script.Contains("Set-Partition -NewDriveLetter", StringComparison.Ordinal))
        {
            Operations.Add("assign-drive");
            return IsUnlocked
                ? Ok("{\"drive\":\"V:\"}")
                : Task.FromResult(new ProcessResult(1, "", "The vault is locked."));
        }
        throw new InvalidOperationException("Unexpected recovery-unlock test PowerShell script.");
    }

    private static Task<ProcessResult> Ok(string json) =>
        Task.FromResult(new ProcessResult(0, json, ""));

    private static string Decode(string arguments)
    {
        const string flag = "-EncodedCommand ";
        var index = arguments.IndexOf(flag, StringComparison.OrdinalIgnoreCase);
        if (index < 0) return "";
        return Encoding.Unicode.GetString(Convert.FromBase64String(
            arguments[(index + flag.Length)..].Trim()));
    }
}

public sealed class VaultBrokerPlatformTests
{
    private const string RecoveryPassword =
        "111111-222222-333333-444444-555555-666666-777777-888888";

    private sealed class ExternalKeyRunner(byte[] expectedKey) : IProcessRunner
    {
        private bool _attached;
        private bool _unlocked;

        public List<string> Operations { get; } = [];
        public byte[]? ExternalKeyStdin { get; private set; }
        public byte[]? PasswordStdin { get; private set; }

        public Task<ProcessResult> RunAsync(string fileName, string arguments,
            string? stdin = null, CancellationToken ct = default)
        {
            var script = Decode(arguments);
            if (script.Contains("Dismount-DiskImage", StringComparison.Ordinal))
            {
                Operations.Add(script.Contains("Lock-BitLocker", StringComparison.Ordinal)
                    ? "lock"
                    : "detach");
                _attached = false;
                _unlocked = false;
                return Ok("{\"ok\":true}");
            }
            if (script.Contains("Mount-DiskImage", StringComparison.Ordinal))
            {
                Operations.Add("mount");
                _attached = true;
                return Ok("{\"mountPoint\":\"\\\\?\\\\Volume{11111111-1111-1111-1111-111111111111}\\\\\",\"drive\":null}");
            }
            if (script.Contains("-RecoveryPassword", StringComparison.Ordinal))
            {
                Operations.Add($"prove-recovery:{stdin}");
                if (!string.Equals(stdin, RecoveryPassword, StringComparison.Ordinal))
                    return Failed("The recovery password is incorrect.");
                _unlocked = true;
                return Ok("{\"ok\":true}");
            }
            if (script.Contains("Unlock-BitLocker", StringComparison.Ordinal)
                && script.Contains("-Password", StringComparison.Ordinal))
                throw new InvalidOperationException(
                    "Legacy device passwords must not use text stdin.");
            if (script.Contains("Get-DiskImage", StringComparison.Ordinal)
                && script.Contains("Get-BitLockerVolume", StringComparison.Ordinal))
            {
                Operations.Add("status");
                if (!_attached) return Ok("{\"state\":\"Locked\",\"drive\":null}");
                return Ok(_unlocked
                    ? "{\"state\":\"Unlocked\",\"drive\":\"V:\"}"
                    : "{\"state\":\"MountedLocked\",\"drive\":null}");
            }
            if (script.Contains("Set-Partition -NewDriveLetter", StringComparison.Ordinal))
            {
                Operations.Add("assign-drive");
                return Ok("{\"drive\":\"V:\"}");
            }
            throw new InvalidOperationException("Unexpected external-key test PowerShell script.");
        }

        public Task<ProcessResult> RunBinaryAsync(string fileName, string arguments,
            ReadOnlyMemory<byte> stdin, CancellationToken ct = default)
        {
            var script = Decode(arguments);
            if (script.Contains("ProtectKeyWithExternalKey", StringComparison.Ordinal))
            {
                ExternalKeyStdin = stdin.ToArray();
                Operations.Add("add-external");
                if (!stdin.Span.SequenceEqual(expectedKey))
                    return Failed("The external key bytes were incorrect.");
                return Ok("{\"deviceProtectorId\":\"{22222222-2222-2222-2222-222222222222}\"}");
            }
            if (script.Contains("UnlockWithExternalKey", StringComparison.Ordinal))
            {
                ExternalKeyStdin = stdin.ToArray();
                Operations.Add("prove-external");
                if (!stdin.Span.SequenceEqual(expectedKey))
                    return Ok("{\"ok\":false,\"returnValue\":1}");
                _unlocked = true;
                return Ok("{\"ok\":true,\"returnValue\":0,\"deviceProtectorId\":\"{22222222-2222-2222-2222-222222222222}\"}");
            }
            if (script.Contains("Unlock-BitLocker", StringComparison.Ordinal)
                && script.Contains("-Password", StringComparison.Ordinal))
            {
                PasswordStdin = stdin.ToArray();
                Operations.Add($"prove-password:{Encoding.ASCII.GetString(stdin.Span)}");
                _unlocked = true;
                return Ok("{\"ok\":true}");
            }
            throw new InvalidOperationException("Unexpected external-key binary-input script.");
        }

        private static Task<ProcessResult> Ok(string json) =>
            Task.FromResult(new ProcessResult(0, json, ""));

        private static Task<ProcessResult> Failed(string error) =>
            Task.FromResult(new ProcessResult(1, "", error));

        private static string Decode(string arguments)
        {
            const string flag = "-EncodedCommand ";
            var index = arguments.IndexOf(flag, StringComparison.OrdinalIgnoreCase);
            if (index < 0) return "";
            return Encoding.Unicode.GetString(Convert.FromBase64String(
                arguments[(index + flag.Length)..].Trim()));
        }
    }

    private sealed class BlockingRunner : IProcessRunner
    {
        public TaskCompletionSource Started { get; } = new(
            TaskCreationOptions.RunContinuationsAsynchronously);

        public async Task<ProcessResult> RunAsync(string fileName, string arguments,
            string? stdin = null, CancellationToken ct = default)
        {
            Started.TrySetResult();
            await Task.Delay(Timeout.InfiniteTimeSpan, ct);
            return new ProcessResult(0, "{}", "");
        }
    }

    private sealed class CreatePasswordRunner(string vhdPath) : IProcessRunner
    {
        public byte[]? PasswordStdin { get; private set; }
        public ReadOnlyMemory<byte> BorrowedPasswordStdin { get; private set; }
        public List<(string File, string? Stdin)> TextCalls { get; } = [];

        public Task<ProcessResult> RunAsync(string fileName, string arguments,
            string? stdin = null, CancellationToken ct = default)
        {
            TextCalls.Add((fileName, stdin));
            if (fileName.Equals("diskpart.exe", StringComparison.OrdinalIgnoreCase))
            {
                File.WriteAllText(vhdPath, "created vault fixture");
                return Ok("attached");
            }

            var script = Decode(arguments);
            if (script.Contains("Initialize-Disk", StringComparison.Ordinal))
                return Ok("{\"drive\":\"V:\"}");
            if (script.Contains("Dismount-DiskImage", StringComparison.Ordinal))
                return Ok("{\"ok\":true}");
            throw new InvalidOperationException("Unexpected text-input create script.");
        }

        public Task<ProcessResult> RunBinaryAsync(string fileName, string arguments,
            ReadOnlyMemory<byte> stdin, CancellationToken ct = default)
        {
            var script = Decode(arguments);
            if (!script.Contains("Enable-BitLocker", StringComparison.Ordinal))
                throw new InvalidOperationException("Unexpected binary-input create script.");
            BorrowedPasswordStdin = stdin;
            PasswordStdin = stdin.ToArray();
            return Ok("{\"recoveryPassword\":\"111111-222222\",\"deviceProtectorId\":\"{11111111-1111-1111-1111-111111111111}\"}");
        }

        private static Task<ProcessResult> Ok(string json) =>
            Task.FromResult(new ProcessResult(0, json, ""));

        private static string Decode(string arguments)
        {
            const string flag = "-EncodedCommand ";
            var index = arguments.IndexOf(flag, StringComparison.OrdinalIgnoreCase);
            if (index < 0) return "";
            return Encoding.Unicode.GetString(Convert.FromBase64String(
                arguments[(index + flag.Length)..].Trim()));
        }
    }

    private sealed class ProtectorRunner(string protectorJson) : IProcessRunner
    {
        public bool RemovalAttempted { get; private set; }

        public Task<ProcessResult> RunAsync(string fileName, string arguments,
            string? stdin = null, CancellationToken ct = default)
        {
            var script = Decode(arguments);
            if (script.Contains("Remove-BitLockerKeyProtector", StringComparison.Ordinal))
            {
                RemovalAttempted = true;
                return Task.FromResult(new ProcessResult(0, "{\"ok\":true}", ""));
            }
            if (script.Contains("Get-DiskImage", StringComparison.Ordinal))
                return Task.FromResult(new ProcessResult(0,
                    "{\"state\":\"Unlocked\",\"drive\":\"V:\"}", ""));
            return Task.FromResult(new ProcessResult(0, protectorJson, ""));
        }

        private static string Decode(string arguments)
        {
            const string flag = "-EncodedCommand ";
            var index = arguments.IndexOf(flag, StringComparison.OrdinalIgnoreCase);
            if (index < 0) return "";
            return Encoding.Unicode.GetString(Convert.FromBase64String(
                arguments[(index + flag.Length)..].Trim()));
        }
    }

    private sealed class AlreadyUnlockedEnrolmentRunner : IProcessRunner
    {
        public List<string> Operations { get; } = new();

        public Task<ProcessResult> RunAsync(string fileName, string arguments,
            string? stdin = null, CancellationToken ct = default)
        {
            var script = Decode(arguments);
            if (script.Contains("Mount-DiskImage", StringComparison.Ordinal))
            {
                Operations.Add("mount");
                return Ok("{\"mountPoint\":\"V:\",\"drive\":null}");
            }
            if (script.Contains("Dismount-DiskImage", StringComparison.Ordinal))
            {
                Operations.Add("lock");
                return Ok("{\"ok\":true}");
            }
            if (script.Contains("Add-BitLockerKeyProtector", StringComparison.Ordinal))
                throw new InvalidOperationException(
                    "Legacy device passwords must not use text stdin.");
            if (script.Contains("-RecoveryPassword", StringComparison.Ordinal))
            {
                Operations.Add($"prove-recovery:{stdin}");
                return Ok("{\"ok\":true}");
            }
            if (script.Contains("Get-DiskImage", StringComparison.Ordinal))
            {
                Operations.Add("status");
                return Ok("{\"state\":\"Unlocked\",\"drive\":\"V:\"}");
            }
            throw new InvalidOperationException("Unexpected test PowerShell script.");
        }

        public Task<ProcessResult> RunBinaryAsync(string fileName, string arguments,
            ReadOnlyMemory<byte> stdin, CancellationToken ct = default)
        {
            var script = Decode(arguments);
            if (!script.Contains("Add-BitLockerKeyProtector", StringComparison.Ordinal)
                || !script.Contains("-PasswordProtector", StringComparison.Ordinal))
                throw new InvalidOperationException("Unexpected binary enrolment script.");
            Operations.Add("add-device");
            return Ok("{\"deviceProtectorId\":\"{22222222-2222-2222-2222-222222222222}\"}");
        }

        private static Task<ProcessResult> Ok(string json) =>
            Task.FromResult(new ProcessResult(0, json, ""));

        private static string Decode(string arguments)
        {
            const string flag = "-EncodedCommand ";
            var index = arguments.IndexOf(flag, StringComparison.OrdinalIgnoreCase);
            if (index < 0) return "";
            return Encoding.Unicode.GetString(Convert.FromBase64String(
                arguments[(index + flag.Length)..].Trim()));
        }
    }

    private sealed class ExistingEnrolmentProofRunner(
        string validRecoveryPassword, string validDeviceSecret) : IProcessRunner
    {
        private bool _attached = true;

        public bool IsUnlocked { get; private set; } = true;
        public List<string> Operations { get; } = [];

        public Task<ProcessResult> RunAsync(string fileName, string arguments,
            string? stdin = null, CancellationToken ct = default)
        {
            var script = Decode(arguments);
            if (script.Contains("Dismount-DiskImage", StringComparison.Ordinal))
            {
                Operations.Add(script.Contains("Lock-BitLocker", StringComparison.Ordinal)
                    ? "lock"
                    : "detach");
                _attached = false;
                IsUnlocked = false;
                return Ok("{\"ok\":true}");
            }
            if (script.Contains("Mount-DiskImage", StringComparison.Ordinal))
            {
                Operations.Add("mount");
                _attached = true;
                return Ok("{\"mountPoint\":\"\\\\?\\\\Volume{11111111-1111-1111-1111-111111111111}\\\\\",\"drive\":null}");
            }
            if (script.Contains("Unlock-BitLocker", StringComparison.Ordinal)
                && script.Contains("-RecoveryPassword", StringComparison.Ordinal))
            {
                Operations.Add($"prove-recovery:{stdin}");
                if (!string.Equals(stdin, validRecoveryPassword, StringComparison.Ordinal))
                    return Failed("The recovery password is incorrect.");
                IsUnlocked = true;
                return Ok("{\"ok\":true}");
            }
            if (script.Contains("Unlock-BitLocker", StringComparison.Ordinal)
                && script.Contains("-Password", StringComparison.Ordinal))
                throw new InvalidOperationException(
                    "Legacy device passwords must not use text stdin.");
            if (script.Contains("Get-DiskImage", StringComparison.Ordinal)
                && script.Contains("Get-BitLockerVolume", StringComparison.Ordinal))
            {
                Operations.Add("status");
                if (!_attached) return Ok("{\"state\":\"Locked\",\"drive\":null}");
                return Ok(IsUnlocked
                    ? "{\"state\":\"Unlocked\",\"drive\":\"V:\"}"
                    : "{\"state\":\"MountedLocked\",\"drive\":null}");
            }
            throw new InvalidOperationException(
                "Unexpected existing-enrolment proof PowerShell script.");
        }

        public Task<ProcessResult> RunBinaryAsync(string fileName, string arguments,
            ReadOnlyMemory<byte> stdin, CancellationToken ct = default)
        {
            var script = Decode(arguments);
            if (!script.Contains("Unlock-BitLocker", StringComparison.Ordinal)
                || !script.Contains("-Password", StringComparison.Ordinal))
                throw new InvalidOperationException(
                    "Unexpected existing-enrolment binary-input script.");
            var suppliedSecret = Encoding.ASCII.GetString(stdin.Span);
            Operations.Add($"prove-device:{suppliedSecret}");
            if (!string.Equals(suppliedSecret, validDeviceSecret, StringComparison.Ordinal))
                return Failed("The password is incorrect.");
            IsUnlocked = true;
            return Ok("{\"ok\":true}");
        }

        private static Task<ProcessResult> Ok(string json) =>
            Task.FromResult(new ProcessResult(0, json, ""));

        private static Task<ProcessResult> Failed(string error) =>
            Task.FromResult(new ProcessResult(1, "", error));

        private static string Decode(string arguments)
        {
            const string flag = "-EncodedCommand ";
            var index = arguments.IndexOf(flag, StringComparison.OrdinalIgnoreCase);
            if (index < 0) return "";
            return Encoding.Unicode.GetString(Convert.FromBase64String(
                arguments[(index + flag.Length)..].Trim()));
        }
    }

    private sealed class ResumeProvisioningRunner(bool hasRecoverableKey) : IProcessRunner
    {
        private const string Recovery =
            "111111-222222-333333-444444-555555-666666-777777-888888";
        private int _statusCalls;
        public List<string> Operations { get; } = [];

        public Task<ProcessResult> RunAsync(string fileName, string arguments,
            string? stdin = null, CancellationToken ct = default)
        {
            var script = Decode(arguments);
            if (script.Contains("Get-DiskImage", StringComparison.Ordinal)
                && !script.Contains("Mount-DiskImage", StringComparison.Ordinal)
                && !script.Contains("Dismount-DiskImage", StringComparison.Ordinal))
            {
                Operations.Add("status");
                _statusCalls++;
                return Ok(_statusCalls == 1
                    ? "{\"state\":\"Locked\",\"drive\":null}"
                    : "{\"state\":\"MountedLocked\",\"drive\":null}");
            }
            if (script.Contains("Mount-DiskImage", StringComparison.Ordinal))
            {
                Operations.Add("mount");
                return Ok("{\"mountPoint\":\"V:\",\"drive\":null}");
            }
            if (script.Contains("Unlock-BitLocker", StringComparison.Ordinal))
                throw new InvalidOperationException(
                    "Legacy device passwords must not use text stdin.");
            if (script.Contains("Expected one device protector", StringComparison.Ordinal))
            {
                Operations.Add("inspect-protectors");
                return Ok(hasRecoverableKey
                    ? $"{{\"deviceProtectorId\":\"{{11111111-1111-1111-1111-111111111111}}\",\"recoveryPassword\":\"{Recovery}\",\"recoveryProtectorId\":\"{{22222222-2222-2222-2222-222222222222}}\"}}"
                    : "{\"deviceProtectorId\":\"{11111111-1111-1111-1111-111111111111}\",\"recoveryPassword\":null,\"recoveryProtectorId\":null}");
            }
            if (script.Contains("-RecoveryPasswordProtector", StringComparison.Ordinal))
            {
                Operations.Add("add-recovery");
                return Ok($"{{\"recoveryPassword\":\"{Recovery}\",\"recoveryProtectorId\":\"{{33333333-3333-3333-3333-333333333333}}\"}}");
            }
            if (script.Contains("Dismount-DiskImage", StringComparison.Ordinal))
            {
                Operations.Add("detach");
                return Ok("{\"ok\":true}");
            }
            throw new InvalidOperationException("Unexpected provisioning-resume script.");
        }

        public Task<ProcessResult> RunBinaryAsync(string fileName, string arguments,
            ReadOnlyMemory<byte> stdin, CancellationToken ct = default)
        {
            var script = Decode(arguments);
            if (!script.Contains("Unlock-BitLocker", StringComparison.Ordinal)
                || !script.Contains("-Password", StringComparison.Ordinal))
                throw new InvalidOperationException(
                    "Unexpected provisioning-resume binary-input script.");
            Operations.Add($"unlock:{Encoding.ASCII.GetString(stdin.Span)}");
            return Ok("{\"ok\":true}");
        }

        private static Task<ProcessResult> Ok(string json) =>
            Task.FromResult(new ProcessResult(0, json, ""));

        private static string Decode(string arguments)
        {
            const string flag = "-EncodedCommand ";
            var index = arguments.IndexOf(flag, StringComparison.OrdinalIgnoreCase);
            if (index < 0) return "";
            return Encoding.Unicode.GetString(Convert.FromBase64String(
                arguments[(index + flag.Length)..].Trim()));
        }
    }

    [Fact]
    public async Task RemoveDeviceProtector_RefusesARecoveryPasswordProtector()
    {
        const string recoveryId = "{11111111-1111-1111-1111-111111111111}";
        var runner = new ProtectorRunner(
            "[{\"id\":\"{11111111-1111-1111-1111-111111111111}\",\"type\":\"RecoveryPassword\"}," +
            "{\"id\":\"{22222222-2222-2222-2222-222222222222}\",\"type\":\"RecoveryPassword\"}," +
            "{\"id\":\"{33333333-3333-3333-3333-333333333333}\",\"type\":\"Password\"}]");
        var vhdPath = TemporaryVhd();
        try
        {
            var platform = new VaultBrokerPlatform(vhdPath, new VaultEngine(runner));

            await Assert.ThrowsAsync<VaultOperationException>(() =>
                platform.RemoveDeviceProtectorAsync(recoveryId));

            Assert.False(runner.RemovalAttempted);
        }
        finally { File.Delete(vhdPath); }
    }

    [Fact]
    public async Task RemoveDeviceProtector_RefusesWhenNoRecoveryProtectorWouldRemain()
    {
        const string deviceId = "{33333333-3333-3333-3333-333333333333}";
        var runner = new ProtectorRunner(
            "[{\"id\":\"{33333333-3333-3333-3333-333333333333}\",\"type\":\"Password\"}]");
        var vhdPath = TemporaryVhd();
        try
        {
            var platform = new VaultBrokerPlatform(vhdPath, new VaultEngine(runner));

            await Assert.ThrowsAsync<VaultOperationException>(() =>
                platform.RemoveDeviceProtectorAsync(deviceId));

            Assert.False(runner.RemovalAttempted);
        }
        finally { File.Delete(vhdPath); }
    }

    [Fact]
    public async Task RemoveDeviceProtector_AllowsAPasswordProtectorWhenRecoveryRemains()
    {
        const string deviceId = "{33333333-3333-3333-3333-333333333333}";
        var runner = new ProtectorRunner(
            "[{\"id\":\"{11111111-1111-1111-1111-111111111111}\",\"type\":\"RecoveryPassword\"}," +
            "{\"id\":\"{33333333-3333-3333-3333-333333333333}\",\"type\":\"Password\"}]");
        var vhdPath = TemporaryVhd();
        try
        {
            var platform = new VaultBrokerPlatform(vhdPath, new VaultEngine(runner));

            await platform.RemoveDeviceProtectorAsync(deviceId);

            Assert.True(runner.RemovalAttempted);
        }
        finally { File.Delete(vhdPath); }
    }

    [Fact]
    public async Task RemoveDeviceProtector_AllowsAnExternalKeyProtectorWhenRecoveryRemains()
    {
        const string deviceId = "{33333333-3333-3333-3333-333333333333}";
        var runner = new ProtectorRunner(
            "[{\"id\":\"{11111111-1111-1111-1111-111111111111}\",\"type\":\"RecoveryPassword\"}," +
            "{\"id\":\"{33333333-3333-3333-3333-333333333333}\",\"type\":\"ExternalKey\"}]");
        var vhdPath = TemporaryVhd();
        try
        {
            var platform = new VaultBrokerPlatform(vhdPath, new VaultEngine(runner));

            await platform.RemoveDeviceProtectorAsync(deviceId);

            Assert.True(runner.RemovalAttempted);
        }
        finally { File.Delete(vhdPath); }
    }

    [Fact]
    public async Task EnrolExisting_ExternalEnvelopeAddsAnInMemoryExternalKey()
    {
        var key = Enumerable.Range(0, 32).Select(i => (byte)i).ToArray();
        var runner = new ExternalKeyRunner(key);
        var vhdPath = TemporaryVhd();
        try
        {
            var platform = new VaultBrokerPlatform(vhdPath, new VaultEngine(runner));

            var protectorId = await platform.EnrolExistingAsync(
                RecoveryPassword, ExternalEnvelope(key).AsMemory());

            Assert.Equal("{22222222-2222-2222-2222-222222222222}", protectorId);
            Assert.Equal(key, runner.ExternalKeyStdin);
            Assert.Contains("add-external", runner.Operations);
            Assert.DoesNotContain(runner.Operations,
                operation => operation.StartsWith("prove-password:", StringComparison.Ordinal));
        }
        finally { File.Delete(vhdPath); }
    }

    [Fact]
    public async Task Unlock_ExternalEnvelopeUsesTheExternalKeyAndAssignsADriveLetter()
    {
        var key = Enumerable.Repeat((byte)0xA5, 32).ToArray();
        var runner = new ExternalKeyRunner(key);
        var vhdPath = TemporaryVhd();
        try
        {
            var platform = new VaultBrokerPlatform(vhdPath, new VaultEngine(runner));

            await platform.UnlockAsync(ExternalEnvelope(key).AsMemory());

            Assert.Equal(key, runner.ExternalKeyStdin);
            Assert.Equal(["mount", "prove-external", "assign-drive"], runner.Operations);
        }
        finally { File.Delete(vhdPath); }
    }

    [Fact]
    public async Task Unlock_LegacyBareSecretStillUsesThePasswordProtector()
    {
        var runner = new ExternalKeyRunner(new byte[32]);
        var vhdPath = TemporaryVhd();
        try
        {
            var platform = new VaultBrokerPlatform(vhdPath, new VaultEngine(runner));
            var legacy = new string('A', 64);

            await platform.UnlockAsync(legacy.AsMemory());

            Assert.Contains($"prove-password:{legacy}", runner.Operations);
            Assert.Equal(Encoding.ASCII.GetBytes(legacy), runner.PasswordStdin);
            Assert.DoesNotContain("prove-external", runner.Operations);
        }
        finally { File.Delete(vhdPath); }
    }

    [Fact]
    public async Task Create_LegacyDeviceSecretUsesBinaryInputWithoutMutatingTheCaller()
    {
        var vhdPath = Path.Combine(
            Path.GetTempPath(), $"VaultDrop-platform-create-{Guid.NewGuid():N}.vhdx");
        var runner = new CreatePasswordRunner(vhdPath);
        var secret = new string('A', 64).ToCharArray();
        var originalSecret = secret.ToArray();
        try
        {
            var platform = new VaultBrokerPlatform(vhdPath, new VaultEngine(runner));

            await platform.CreateAsync(500, secret.AsMemory());

            Assert.Equal(Encoding.ASCII.GetBytes(originalSecret), runner.PasswordStdin);
            Assert.Equal(originalSecret, secret);
            Assert.True(runner.BorrowedPasswordStdin.Span.IndexOfAnyExcept((byte)0) < 0);
            Assert.DoesNotContain(runner.TextCalls,
                call => call.Stdin is not null && call.Stdin.Contains(new string(secret)));
        }
        finally { File.Delete(vhdPath); }
    }

    [Fact]
    public async Task Unlock_MalformedExternalEnvelopeFailsWithoutMountingTheVault()
    {
        var runner = new ExternalKeyRunner(new byte[32]);
        var vhdPath = TemporaryVhd();
        try
        {
            var platform = new VaultBrokerPlatform(vhdPath, new VaultEngine(runner));

            await Assert.ThrowsAsync<VaultOperationException>(() =>
                platform.UnlockAsync("VDEK1:not-a-key".AsMemory()));

            Assert.Empty(runner.Operations);
        }
        finally { File.Delete(vhdPath); }
    }

    [Fact]
    public async Task VerifyExistingEnrolment_ExternalKeyProvesRecoveryAndDeviceSeparately()
    {
        var key = Enumerable.Repeat((byte)0x3C, 32).ToArray();
        var runner = new ExternalKeyRunner(key);
        var vhdPath = TemporaryVhd();
        try
        {
            var platform = new VaultBrokerPlatform(vhdPath, new VaultEngine(runner));

            var protectorId = await platform.VerifyExistingEnrolmentAsync(
                RecoveryPassword, ExternalEnvelope(key).AsMemory());

            Assert.Equal("{22222222-2222-2222-2222-222222222222}", protectorId);
            var recoveryProof = runner.Operations.IndexOf($"prove-recovery:{RecoveryPassword}");
            var deviceProof = runner.Operations.IndexOf("prove-external");
            Assert.True(recoveryProof >= 0 && deviceProof > recoveryProof);
            Assert.Equal("lock", runner.Operations[^1]);
        }
        finally { File.Delete(vhdPath); }
    }

    [Fact]
    public async Task EnrolExisting_WhenAlreadyUnlocked_RelocksBeforeProvingRecovery()
    {
        const string recovery = "111111-222222-333333-444444-555555-666666-777777-888888";
        var runner = new AlreadyUnlockedEnrolmentRunner();
        var vhdPath = TemporaryVhd();
        try
        {
            var platform = new VaultBrokerPlatform(vhdPath, new VaultEngine(runner));

            var protectorId = await platform.EnrolExistingAsync(
                recovery, new string('A', 64).AsMemory());

            Assert.Equal("{22222222-2222-2222-2222-222222222222}", protectorId);
            var firstProof = runner.Operations.IndexOf($"prove-recovery:{recovery}");
            Assert.True(firstProof > 0);
            Assert.Contains("lock", runner.Operations.Take(firstProof));
            Assert.True(runner.Operations.IndexOf("lock") < runner.Operations.IndexOf("mount"));
        }
        finally { File.Delete(vhdPath); }
    }

    [Fact]
    public async Task VerifyExistingEnrolment_ProvesRecoveryThenDeviceFromLockedStatesAndEndsLocked()
    {
        const string recovery =
            "111111-222222-333333-444444-555555-666666-777777-888888";
        var secret = new string('A', 64);
        var runner = new ExistingEnrolmentProofRunner(recovery, secret);
        var vhdPath = TemporaryVhd();
        try
        {
            IBrokerVaultPlatform platform = new VaultBrokerPlatform(
                vhdPath, new VaultEngine(runner));

            await platform.VerifyExistingEnrolmentAsync(
                recovery, secret.AsMemory());

            Assert.Equal([
                "status",
                "lock",
                "mount",
                $"prove-recovery:{recovery}",
                "status",
                "lock",
                "mount",
                $"prove-device:{secret}",
                "status",
                "lock",
            ], runner.Operations);
            Assert.False(runner.IsUnlocked);
        }
        finally { File.Delete(vhdPath); }
    }

    [Fact]
    public async Task VerifyExistingEnrolment_WrongStoredSecretFailsDistinctlyAndEndsLocked()
    {
        const string recovery =
            "111111-222222-333333-444444-555555-666666-777777-888888";
        var runner = new ExistingEnrolmentProofRunner(recovery, new string('A', 64));
        var vhdPath = TemporaryVhd();
        try
        {
            IBrokerVaultPlatform platform = new VaultBrokerPlatform(
                vhdPath, new VaultEngine(runner));

            await Assert.ThrowsAsync<WrongPasswordException>(() =>
                platform.VerifyExistingEnrolmentAsync(
                    recovery, new string('B', 64).AsMemory()));

            Assert.False(runner.IsUnlocked);
            Assert.Equal("detach", runner.Operations[^1]);
        }
        finally { File.Delete(vhdPath); }
    }

    [Fact]
    public async Task RecoveryUnlock_WhenAlreadyOpen_RejectsAnArbitraryWrongRecoveryKey()
    {
        const string correctRecovery = "111111-222222-333333-444444-555555-666666-777777-888888";
        const string wrongRecovery = "000000-000000-000000-000000-000000-000000-000000-000000";
        var runner = new AlreadyOpenRecoveryRunner(correctRecovery);
        var vhdPath = TemporaryVhd();
        try
        {
            var platform = new VaultBrokerPlatform(vhdPath, new VaultEngine(runner));

            await Assert.ThrowsAsync<VaultOperationException>(() =>
                platform.UnlockWithRecoveryAsync(wrongRecovery));

            Assert.Equal([
                "status",
                "lock",
                "mount",
                $"prove-recovery:{wrongRecovery}",
                "status",
                "detach",
            ], runner.Operations);
            Assert.False(runner.IsUnlocked);
            Assert.DoesNotContain("assign-drive", runner.Operations);
        }
        finally { File.Delete(vhdPath); }
    }

    [Fact]
    public async Task ResumeCreate_ReturnsExistingRecoveryWithoutAddingAnotherProtector()
    {
        var runner = new ResumeProvisioningRunner(hasRecoverableKey: true);
        var vhdPath = TemporaryVhd();
        try
        {
            var platform = new VaultBrokerPlatform(vhdPath, new VaultEngine(runner));

            var resumed = await platform.ResumeCreateAsync(new string('A', 64).AsMemory());

            Assert.Equal(
                "111111-222222-333333-444444-555555-666666-777777-888888",
                resumed.RecoveryPassword);
            Assert.Equal("{11111111-1111-1111-1111-111111111111}", resumed.DeviceProtectorId);
            Assert.DoesNotContain("add-recovery", runner.Operations);
            Assert.True(runner.Operations.IndexOf("mount")
                        < runner.Operations.IndexOf("inspect-protectors"));
            Assert.Equal("detach", runner.Operations[^1]);
        }
        finally { File.Delete(vhdPath); }
    }

    [Fact]
    public async Task ResumeCreate_AddsRecoveryOnlyWhenNoneCanBeRetrieved()
    {
        var runner = new ResumeProvisioningRunner(hasRecoverableKey: false);
        var vhdPath = TemporaryVhd();
        try
        {
            var platform = new VaultBrokerPlatform(vhdPath, new VaultEngine(runner));

            var resumed = await platform.ResumeCreateAsync(new string('A', 64).AsMemory());

            Assert.Equal(
                "111111-222222-333333-444444-555555-666666-777777-888888",
                resumed.RecoveryPassword);
            Assert.Equal(1, runner.Operations.Count(operation => operation == "add-recovery"));
            Assert.Equal("detach", runner.Operations[^1]);
        }
        finally { File.Delete(vhdPath); }
    }

    [Fact]
    public async Task UnlockCancellation_ReachesTheEngineRunner()
    {
        var runner = new BlockingRunner();
        var vhdPath = TemporaryVhd();
        using var cancellation = new CancellationTokenSource();
        try
        {
            var platform = new VaultBrokerPlatform(vhdPath, new VaultEngine(runner));
            var running = platform.UnlockWithRecoveryAsync(
                "111111-222222-333333-444444-555555-666666-777777-888888",
                cancellation.Token);
            await runner.Started.Task.WaitAsync(TimeSpan.FromSeconds(2));

            cancellation.Cancel();

            await Assert.ThrowsAnyAsync<OperationCanceledException>(() => running);
        }
        finally { File.Delete(vhdPath); }
    }

    private static string TemporaryVhd()
    {
        var path = Path.Combine(Path.GetTempPath(), $"VaultDrop-platform-{Guid.NewGuid():N}.vhdx");
        File.WriteAllText(path, "test fixture");
        return path;
    }

    private static string ExternalEnvelope(ReadOnlySpan<byte> key) =>
        "VDEK1:" + Convert.ToHexString(key);
}
