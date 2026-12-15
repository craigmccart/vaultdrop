using System.Security;
using System.Text;
using VaultDrop.Core.Engine;

namespace VaultDrop.Core.Tests;

public class VaultEngineTests
{
    private sealed class FakeRunner : IProcessRunner
    {
        public readonly List<(string File, string Args, string? Stdin, CancellationToken Token)> Calls = [];
        public readonly List<(string File, string Args, byte[] Stdin, CancellationToken Token)> BinaryCalls = [];
        public ReadOnlyMemory<byte> BorrowedBinaryStdin { get; private set; }
        public Queue<ProcessResult> Results { get; } = new();
        public Action<string, string, string?>? OnRun { get; init; }
        public Task<ProcessResult> RunAsync(string fileName, string arguments, string? stdin = null, CancellationToken ct = default)
        {
            Calls.Add((fileName, arguments, stdin, ct));
            OnRun?.Invoke(fileName, arguments, stdin);
            return Task.FromResult(Results.Count > 0 ? Results.Dequeue() : new ProcessResult(0, "{}", ""));
        }

        public Task<ProcessResult> RunBinaryAsync(string fileName, string arguments,
            ReadOnlyMemory<byte> stdin, CancellationToken ct = default)
        {
            BorrowedBinaryStdin = stdin;
            BinaryCalls.Add((fileName, arguments, stdin.ToArray(), ct));
            return Task.FromResult(Results.Count > 0 ? Results.Dequeue() : new ProcessResult(0, "{}", ""));
        }
    }

    private static SecureString Secret(string s)
    {
        var ss = new SecureString();
        foreach (var c in s) ss.AppendChar(c);
        return ss;
    }

    private static char[] LegacyDeviceSecret() =>
        "0123456789ABCDEF0123456789ABCDEF0123456789ABCDEF0123456789ABCDEF".ToCharArray();

    [Fact]
    public async Task GetStatus_MissingFile_IsNoVault()
    {
        var engine = new VaultEngine(new FakeRunner());
        var st = await engine.GetStatusAsync(@"C:\definitely\missing\vault.vhdx");
        Assert.Equal(VaultState.NoVault, st.State);
    }

    [Fact]
    public async Task GetStatus_ParsesUnlockedJson()
    {
        var runner = new FakeRunner();
        runner.Results.Enqueue(new ProcessResult(0, "{\"state\":\"Unlocked\",\"drive\":\"V:\",\"freeBytes\":123456}", ""));
        var tmp = Path.GetTempFileName(); // exists, so engine consults the script
        try
        {
            var st = await new VaultEngine(runner).GetStatusAsync(tmp);
            Assert.Equal(VaultState.Unlocked, st.State);
            Assert.Equal("V:", st.Drive);
            Assert.Equal(123456, st.FreeBytes);
        }
        finally { File.Delete(tmp); }
    }

    [Fact]
    public async Task Unlock_SendsPasswordViaStdin_NeverInArguments()
    {
        var runner = new FakeRunner();
        runner.Results.Enqueue(new ProcessResult(0, "{\"ok\":true}", ""));
        await new VaultEngine(runner).UnlockAsync("V:", Secret("hunter2"));
        var call = Assert.Single(runner.Calls);
        Assert.Equal("hunter2", call.Stdin);
        Assert.DoesNotContain("hunter2", call.Args);
    }

    [Fact]
    public async Task Unlock_WrongPassword_ThrowsTyped()
    {
        var runner = new FakeRunner();
        runner.Results.Enqueue(new ProcessResult(1, "", "Unlock-BitLocker : The password failed to unlock volume V:."));
        await Assert.ThrowsAsync<WrongPasswordException>(
            () => new VaultEngine(runner).UnlockAsync("V:", Secret("wrong")));
    }

    [Fact]
    public async Task LegacyPasswordUnlock_SendsExactly64BinaryBytesAndClearsItsOwnedCopy()
    {
        var runner = new FakeRunner();
        var secret = LegacyDeviceSecret();
        var originalSecret = secret.ToArray();
        runner.Results.Enqueue(new ProcessResult(0, "{\"ok\":true}", ""));

        await new VaultEngine(runner).UnlockAsync("V:", secret.AsMemory());

        var call = Assert.Single(runner.BinaryCalls);
        Assert.Equal(Encoding.ASCII.GetBytes(originalSecret), call.Stdin);
        Assert.Empty(runner.Calls);
        Assert.True(runner.BorrowedBinaryStdin.Span.IndexOfAnyExcept((byte)0) < 0,
            "the engine-owned password input must be zeroed after the runner returns");
        Assert.Equal(originalSecret, secret);
    }

    [Theory]
    [InlineData("0123456789ABCDEF")]
    [InlineData("0123456789ABCDEF0123456789ABCDEF0123456789ABCDEF0123456789ABCDE")]
    [InlineData("0123456789ABCDEF0123456789ABCDEF0123456789ABCDEF0123456789ABCDEFF")]
    [InlineData("0123456789abcdef0123456789ABCDEF0123456789ABCDEF0123456789ABCDEF")]
    [InlineData("G123456789ABCDEF0123456789ABCDEF0123456789ABCDEF0123456789ABCDEF")]
    public async Task LegacyPasswordUnlock_RejectsAnythingExcept64UppercaseHexCharacters(
        string secret)
    {
        var runner = new FakeRunner();

        await Assert.ThrowsAsync<ArgumentException>(() =>
            new VaultEngine(runner).UnlockAsync("V:", secret.AsMemory()));

        Assert.Empty(runner.Calls);
        Assert.Empty(runner.BinaryCalls);
    }

    [Fact]
    public async Task RecoveryUnlock_SendsKeyViaStdin_NeverInArguments()
    {
        const string recovery = "111111-222222-333333-444444-555555-666666-777777-888888";
        var runner = new FakeRunner();
        runner.Results.Enqueue(new ProcessResult(0, "{\"ok\":true}", ""));

        await new VaultEngine(runner).UnlockWithRecoveryAsync("V:", recovery);

        var call = Assert.Single(runner.Calls);
        Assert.Equal(recovery, call.Stdin);
        Assert.DoesNotContain(recovery, call.Args);
    }

    [Fact]
    public async Task AddPasswordProtector_SendsSecretViaStdinAndReturnsProtectorId()
    {
        var runner = new FakeRunner();
        runner.Results.Enqueue(new ProcessResult(0, "{\"deviceProtectorId\":\"{DEVICE-ID}\"}", ""));

        var id = await new VaultEngine(runner).AddPasswordProtectorAsync("V:", Secret("new-device-secret"));

        Assert.Equal("{DEVICE-ID}", id);
        Assert.Equal("new-device-secret", Assert.Single(runner.Calls).Stdin);
    }

    [Fact]
    public async Task LegacyPasswordProtectorAdd_UsesBinaryInputAndClearsItsOwnedCopy()
    {
        var runner = new FakeRunner();
        var secret = LegacyDeviceSecret();
        runner.Results.Enqueue(new ProcessResult(0,
            "{\"deviceProtectorId\":\"{DEVICE-ID}\"}", ""));

        var id = await new VaultEngine(runner)
            .AddPasswordProtectorAsync("V:", secret.AsMemory());

        Assert.Equal("{DEVICE-ID}", id);
        Assert.Equal(Encoding.ASCII.GetBytes(secret), Assert.Single(runner.BinaryCalls).Stdin);
        Assert.Empty(runner.Calls);
        Assert.True(runner.BorrowedBinaryStdin.Span.IndexOfAnyExcept((byte)0) < 0);
    }

    [Fact]
    public async Task AddExternalKeyProtector_SendsExactly32BinaryBytesAndClearsItsOwnedCopy()
    {
        var runner = new FakeRunner();
        var key = Enumerable.Range(0, 32).Select(i => (byte)i).ToArray();
        var originalKey = key.ToArray();
        const string protectorId = "{11111111-2222-3333-4444-555555555555}";
        runner.Results.Enqueue(new ProcessResult(0,
            $"{{\"deviceProtectorId\":\"{protectorId}\"}}", ""));

        var id = await new VaultEngine(runner).AddExternalKeyProtectorAsync("V:", key);

        var call = Assert.Single(runner.BinaryCalls);
        Assert.Equal(protectorId, id);
        Assert.Equal(originalKey, call.Stdin);
        Assert.Empty(runner.Calls);
        Assert.DoesNotContain(Convert.ToHexString(originalKey), call.Args,
            StringComparison.OrdinalIgnoreCase);
        Assert.True(runner.BorrowedBinaryStdin.Span.IndexOfAnyExcept((byte)0) < 0,
            "the engine-owned process-input copy must be zeroed after the runner returns");
        Assert.Equal(originalKey, key);
    }

    [Fact]
    public async Task AddExternalKeyProtector_RejectsWrongLengthBeforeStartingPowerShell()
    {
        var runner = new FakeRunner();

        await Assert.ThrowsAsync<ArgumentException>(() =>
            new VaultEngine(runner).AddExternalKeyProtectorAsync("V:", new byte[31]));

        Assert.Empty(runner.Calls);
    }

    [Fact]
    public async Task AddExternalKeyProtector_RejectsAnInvalidProtectorId()
    {
        var runner = new FakeRunner();
        runner.Results.Enqueue(new ProcessResult(0,
            "{\"deviceProtectorId\":\"not-a-guid\"}", ""));

        await Assert.ThrowsAsync<VaultOperationException>(() =>
            new VaultEngine(runner).AddExternalKeyProtectorAsync("V:", new byte[32]));
    }

    [Fact]
    public async Task ExternalKeyUnlock_SendsExactly32BinaryBytesAndClearsItsOwnedCopy()
    {
        var runner = new FakeRunner();
        var key = Enumerable.Range(32, 32).Select(i => (byte)i).ToArray();
        var originalKey = key.ToArray();
        runner.Results.Enqueue(new ProcessResult(0,
            "{\"ok\":true,\"returnValue\":0,\"deviceProtectorId\":\"{11111111-2222-3333-4444-555555555555}\"}", ""));

        var protectorId = await new VaultEngine(runner).UnlockWithExternalKeyAsync("V:", key);

        var call = Assert.Single(runner.BinaryCalls);
        Assert.Equal("{11111111-2222-3333-4444-555555555555}", protectorId);
        Assert.Equal(originalKey, call.Stdin);
        Assert.Empty(runner.Calls);
        Assert.DoesNotContain(Convert.ToHexString(originalKey), call.Args,
            StringComparison.OrdinalIgnoreCase);
        Assert.True(runner.BorrowedBinaryStdin.Span.IndexOfAnyExcept((byte)0) < 0,
            "the engine-owned process-input copy must be zeroed after the runner returns");
        Assert.Equal(originalKey, key);
    }

    [Fact]
    public async Task ExternalKeyUnlock_RejectsSuccessWithoutTheExactProtectorId()
    {
        var runner = new FakeRunner();
        runner.Results.Enqueue(new ProcessResult(0,
            "{\"ok\":true,\"returnValue\":0,\"deviceProtectorId\":\"not-a-guid\"}", ""));

        await Assert.ThrowsAsync<VaultOperationException>(() =>
            new VaultEngine(runner).UnlockWithExternalKeyAsync("V:", new byte[32]));
    }

    [Fact]
    public async Task ExternalKeyUnlock_NonzeroWmiReturnPreservesTheExactWmiCode()
    {
        var runner = new FakeRunner();
        runner.Results.Enqueue(new ProcessResult(0,
            "{\"ok\":false,\"returnValue\":2150694972}", ""));

        var ex = await Assert.ThrowsAsync<BitLockerWmiResultException>(() =>
            new VaultEngine(runner).UnlockWithExternalKeyAsync("V:", new byte[32]));

        Assert.Equal(2150694972u, ex.ReturnValue);
        Assert.Contains("0x", ex.Detail, StringComparison.OrdinalIgnoreCase);
    }

    [Fact]
    public void BitLockerWmiResultException_IsAVaultOperationException()
    {
        Assert.IsAssignableFrom<VaultOperationException>(new BitLockerWmiResultException(1));
    }

    [Fact]
    public async Task ProvisioningProtectors_ReturnExistingRecoveryWithoutSecretInput()
    {
        var runner = new FakeRunner();
        const string recovery = "111111-222222-333333-444444-555555-666666-777777-888888";
        runner.Results.Enqueue(new ProcessResult(0,
            $"{{\"deviceProtectorId\":\"{{11111111-1111-1111-1111-111111111111}}\"," +
            $"\"recoveryPassword\":\"{recovery}\",\"recoveryProtectorId\":\"{{22222222-2222-2222-2222-222222222222}}\"}}",
            ""));

        var protectors = await new VaultEngine(runner)
            .GetProvisioningProtectorsAsync("V:");

        Assert.Equal("{11111111-1111-1111-1111-111111111111}", protectors.DeviceProtectorId);
        Assert.Equal(recovery, protectors.RecoveryPassword);
        Assert.Equal("{22222222-2222-2222-2222-222222222222}", protectors.RecoveryProtectorId);
        Assert.Null(Assert.Single(runner.Calls).Stdin);
    }

    [Fact]
    public async Task AddRecoveryProtector_ReturnsGeneratedPasswordAndProtectorId()
    {
        var runner = new FakeRunner();
        const string recovery = "111111-222222-333333-444444-555555-666666-777777-888888";
        runner.Results.Enqueue(new ProcessResult(0,
            $"{{\"recoveryPassword\":\"{recovery}\",\"recoveryProtectorId\":\"{{22222222-2222-2222-2222-222222222222}}\"}}",
            ""));

        var created = await new VaultEngine(runner).AddRecoveryProtectorAsync("V:");

        Assert.Equal(recovery, created.RecoveryPassword);
        Assert.Equal("{22222222-2222-2222-2222-222222222222}", created.ProtectorId);
        Assert.Null(Assert.Single(runner.Calls).Stdin);
    }

    [Fact]
    public async Task NonUnlockFailure_MentioningPassword_IsNotAWrongPasswordError()
    {
        // Enable-BitLocker's own parameters are named -Password/-PasswordProtector,
        // so unrelated encryption failures routinely echo "password". Treating those
        // as a wrong-password error sends callers down the wrong recovery path.
        var runner = new FakeRunner();
        runner.Results.Enqueue(new ProcessResult(1, "",
            "Enable-BitLocker : Group Policy does not permit password protectors on this volume."));
        var tmp = Path.GetTempFileName();
        try
        {
            var ex = await Assert.ThrowsAsync<VaultOperationException>(
                () => new VaultEngine(runner).GetStatusAsync(tmp));
            Assert.Contains("Group Policy", ex.Detail);
        }
        finally { File.Delete(tmp); }
    }

    [Fact]
    public void WrongPasswordException_IsAVaultOperationException()
    {
        // Callers catch VaultOperationException as the general failure type; if the
        // password case sits outside that hierarchy it escapes their handlers.
        Assert.IsAssignableFrom<VaultOperationException>(new WrongPasswordException());
    }

    [Fact]
    public async Task Mount_ReturnsDriveFromJson()
    {
        var runner = new FakeRunner();
        runner.Results.Enqueue(new ProcessResult(0, "{\"drive\":\"V:\"}", ""));
        Assert.Equal("V:", await new VaultEngine(runner).MountAsync(@"C:\v\vault.vhdx"));
    }

    [Fact]
    public async Task Mount_ForwardsCancellationToThePrivilegedRunner()
    {
        var runner = new FakeRunner();
        runner.Results.Enqueue(new ProcessResult(0, "{\"drive\":\"V:\"}", ""));
        using var cancellation = new CancellationTokenSource();

        await new VaultEngine(runner).MountAsync(@"C:\v\vault.vhdx", cancellation.Token);

        Assert.Equal(cancellation.Token, Assert.Single(runner.Calls).Token);
    }

    [Fact]
    public async Task Failure_SurfacesStderrInException()
    {
        var runner = new FakeRunner();
        runner.Results.Enqueue(new ProcessResult(1, "", "Mount-DiskImage : The file is in use."));
        var ex = await Assert.ThrowsAsync<VaultOperationException>(
            () => new VaultEngine(runner).MountAsync(@"C:\v\vault.vhdx"));
        Assert.Contains("in use", ex.Detail);
    }

    [Fact]
    public async Task CreateVault_RunsStagesInOrder_AndReturnsRecoveryPassword()
    {
        var vhd = Path.Combine(Path.GetTempPath(), $"vd-{Guid.NewGuid():N}.vhdx");
        var runner = new FakeRunner
        {
            OnRun = (file, _, _) =>
            {
                if (file.Equals("diskpart.exe", StringComparison.OrdinalIgnoreCase))
                    File.WriteAllText(vhd, "created vault fixture");
            },
        };
        runner.Results.Enqueue(new ProcessResult(0, "DiskPart successfully attached", "")); // diskpart
        runner.Results.Enqueue(new ProcessResult(0, "{\"drive\":\"V:\"}", ""));             // init/format
        runner.Results.Enqueue(new ProcessResult(0, "{\"recoveryPassword\":\"111111-222222\",\"keyProtectorId\":\"{id}\"}", "")); // bitlocker
        runner.Results.Enqueue(new ProcessResult(0, "{\"ok\":true}", ""));                  // lock
        try
        {
            var rp = await new VaultEngine(runner).CreateVaultAsync(vhd, 500, Secret("pw12345678"));

            Assert.Equal("111111-222222", rp);
            Assert.Equal(4, runner.Calls.Count);
            Assert.Equal("diskpart.exe", runner.Calls[0].File);
            Assert.Contains("create vdisk", runner.Calls[0].Stdin);
            Assert.Equal("pw12345678", runner.Calls[2].Stdin); // only the bitlocker stage sees the password
            Assert.DoesNotContain("pw12345678", runner.Calls[2].Args);
        }
        finally { File.Delete(vhd); }
    }

    [Fact]
    public async Task CreateVault_OnStageFailure_CleansUpPartialFile()
    {
        var vhd = Path.Combine(Path.GetTempPath(), $"vd-{Guid.NewGuid():N}.vhdx");
        var runner = new FakeRunner
        {
            OnRun = (file, _, _) =>
            {
                if (file.Equals("diskpart.exe", StringComparison.OrdinalIgnoreCase))
                    File.WriteAllText(vhd, "partial");
            },
        };
        runner.Results.Enqueue(new ProcessResult(0, "attached", ""));      // diskpart ok
        runner.Results.Enqueue(new ProcessResult(1, "", "format blew up")); // init/format fails
        runner.Results.Enqueue(new ProcessResult(0, "{\"ok\":true}", ""));  // cleanup lock/dismount

        await Assert.ThrowsAsync<VaultOperationException>(
            () => new VaultEngine(runner).CreateVaultAsync(vhd, 500, Secret("pw12345678")));

        Assert.False(File.Exists(vhd), "partial vhdx should be deleted so retry starts fresh");
    }

    [Fact]
    public async Task CreateVault_LegacyDeviceSecretUsesBinaryInputAndClearsItsOwnedCopy()
    {
        var vhd = Path.Combine(Path.GetTempPath(), $"vd-binary-{Guid.NewGuid():N}.vhdx");
        var secret = LegacyDeviceSecret();
        var originalSecret = secret.ToArray();
        var runner = new FakeRunner
        {
            OnRun = (file, _, _) =>
            {
                if (file.Equals("diskpart.exe", StringComparison.OrdinalIgnoreCase))
                    File.WriteAllText(vhd, "created vault fixture");
            },
        };
        runner.Results.Enqueue(new ProcessResult(0, "attached", ""));
        runner.Results.Enqueue(new ProcessResult(0, "{\"drive\":\"V:\"}", ""));
        runner.Results.Enqueue(new ProcessResult(0,
            "{\"recoveryPassword\":\"111111-222222\",\"deviceProtectorId\":\"{id}\"}", ""));
        runner.Results.Enqueue(new ProcessResult(0, "{\"ok\":true}", ""));

        try
        {
            var created = await new VaultEngine(runner).CreateVaultWithMetadataAsync(
                vhd, 500, secret.AsMemory());
            var expectedSecret = new string(originalSecret);

            Assert.Equal("111111-222222", created.RecoveryPassword);
            var call = Assert.Single(runner.BinaryCalls);
            Assert.Equal(Encoding.ASCII.GetBytes(originalSecret), call.Stdin);
            Assert.DoesNotContain(expectedSecret, call.Args);
            Assert.True(runner.BorrowedBinaryStdin.Span.IndexOfAnyExcept((byte)0) < 0);
            Assert.Equal(originalSecret, secret);
            Assert.DoesNotContain(runner.Calls, processCall => processCall.Stdin is not null
                && processCall.Stdin.Contains(expectedSecret, StringComparison.Ordinal));
        }
        finally { File.Delete(vhd); }
    }

    [Fact]
    public async Task CreateVault_CleanupPinsTheCreatedIdentityAgainstReplacement()
    {
        var vhd = Path.Combine(Path.GetTempPath(), $"vd-pinned-{Guid.NewGuid():N}.vhdx");
        var moved = vhd + ".moved";
        var replacementWasBlocked = false;
        var runner = new FakeRunner
        {
            OnRun = (file, _, _) =>
            {
                if (file.Equals("diskpart.exe", StringComparison.OrdinalIgnoreCase))
                {
                    File.WriteAllText(vhd, "created by diskpart");
                    return;
                }

                if (File.Exists(vhd) && !replacementWasBlocked)
                    replacementWasBlocked = Record.Exception(() => File.Move(vhd, moved)) is not null;
            },
        };
        runner.Results.Enqueue(new ProcessResult(0, "attached", ""));
        runner.Results.Enqueue(new ProcessResult(1, "", "format failed"));
        runner.Results.Enqueue(new ProcessResult(0, "{\"ok\":true}", ""));

        try
        {
            await Assert.ThrowsAsync<VaultOperationException>(() =>
                new VaultEngine(runner).CreateVaultAsync(vhd, 500, Secret("pw12345678")));

            Assert.True(replacementWasBlocked);
            Assert.False(File.Exists(vhd));
            Assert.False(File.Exists(moved));
        }
        finally
        {
            File.Delete(vhd);
            File.Delete(moved);
        }
    }

    [Fact]
    public async Task CreateVault_WhenTargetExistedBeforeTheAttempt_NeverDeletesIt()
    {
        var runner = new FakeRunner();
        runner.Results.Enqueue(new ProcessResult(1, "", "DiskPart refused the existing file"));
        var vhd = Path.Combine(Path.GetTempPath(), $"vd-existing-{Guid.NewGuid():N}.vhdx");
        File.WriteAllText(vhd, "existing encrypted vault");

        try
        {
            await Assert.ThrowsAsync<VaultOperationException>(
                () => new VaultEngine(runner).CreateVaultAsync(vhd, 500, Secret("pw12345678")));

            Assert.True(File.Exists(vhd));
            Assert.Equal("existing encrypted vault", File.ReadAllText(vhd));
        }
        finally { File.Delete(vhd); }
    }

    [Fact]
    public async Task CreateVault_WhenAFileAppearsDuringFailedDiskpart_NeverDeletesTheAmbiguousFile()
    {
        var vhd = Path.Combine(Path.GetTempPath(), $"vd-race-{Guid.NewGuid():N}.vhdx");
        var runner = new FakeRunner
        {
            OnRun = (file, _, _) =>
            {
                if (file.Equals("diskpart.exe", StringComparison.OrdinalIgnoreCase))
                    File.WriteAllText(vhd, "appeared during failed creation");
            },
        };
        runner.Results.Enqueue(new ProcessResult(1, "", "DiskPart failed"));

        try
        {
            await Assert.ThrowsAsync<VaultOperationException>(
                () => new VaultEngine(runner).CreateVaultAsync(vhd, 500, Secret("pw12345678")));

            Assert.True(File.Exists(vhd));
            Assert.Equal("appeared during failed creation", File.ReadAllText(vhd));
        }
        finally { File.Delete(vhd); }
    }
}
