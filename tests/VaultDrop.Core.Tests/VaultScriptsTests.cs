using System.Reflection;
using System.Security.Cryptography;
using System.Text;
using VaultDrop.Core.Engine;

namespace VaultDrop.Core.Tests;

public class VaultScriptsTests
{
    private const string ValidLegacyPassword =
        "0123456789ABCDEF0123456789ABCDEF0123456789ABCDEF0123456789ABCDEF";

    private static string Enc(string script) =>
        Convert.ToBase64String(Encoding.Unicode.GetBytes(script));

    private static Task<ProcessResult> RunBinaryScriptAsync(string script,
        ReadOnlyMemory<byte> input) =>
        new ProcessRunner().RunBinaryAsync("powershell.exe",
            $"-NoProfile -NonInteractive -EncodedCommand {Enc(script)}", input);

    private static Task<ProcessResult> ParseScriptAsync(string script) =>
        new ProcessRunner().RunAsync("powershell.exe",
            $"-NoProfile -NonInteractive -EncodedCommand {Enc("""
$ErrorActionPreference = 'Stop'
$tokens = $null
$errors = $null
$source = [Console]::In.ReadToEnd()
[Management.Automation.Language.Parser]::ParseInput(
  $source, [ref]$tokens, [ref]$errors) | Out-Null
if ($errors.Count -gt 0) {
  throw (($errors | ForEach-Object Message) -join [Environment]::NewLine)
}
""")}", script);

    private const string FakeVolume = """
function Get-CimInstance {
  [CmdletBinding()]
  param([string]$Namespace, [string]$ClassName)
  [pscustomobject]@{ DriveLetter = 'V:'; DeviceID = '\\?\Volume{AAAAAAAA-BBBB-CCCC-DDDD-EEEEEEEEEEEE}\' }
}
""";

    private static string UnlockWmiFixture(ReadOnlySpan<byte> input, string scenario)
    {
        var fingerprint = Convert.ToHexString(SHA256.HashData(input));
        return """
$script:scenario = '__SCENARIO__'
$script:lockStatusCalls = 0
function Invoke-CimMethod {
  [CmdletBinding()]
  param($InputObject, [string]$MethodName, [hashtable]$Arguments)
  switch ($MethodName) {
    'GetLockStatus' {
      $script:lockStatusCalls++
      if ($script:lockStatusCalls -eq 1) {
        if ($script:scenario -eq 'missing-initial-status') { [pscustomobject]@{}; return }
        if ($script:scenario -eq 'invalid-initial-lock-status') {
          [pscustomobject]@{ ReturnValue = [uint32]0; LockStatus = [uint32]7 }; return
        }
        [pscustomobject]@{ ReturnValue = [uint32]0; LockStatus = [uint32]1 }; return
      }
      if ($script:scenario -eq 'missing-verified-lock-status') {
        [pscustomobject]@{ ReturnValue = [uint32]0 }; return
      }
      [pscustomobject]@{ ReturnValue = [uint32]0; LockStatus = [uint32]0 }; return
    }
    'UnlockWithExternalKey' {
      if ($script:scenario -eq 'missing-unlock-return-value') { [pscustomobject]@{}; return }
      [pscustomobject]@{ ReturnValue = [uint32]0 }; return
    }
    'GetKeyProtectors' {
      if ($script:scenario -eq 'missing-list-return-value') {
        [pscustomobject]@{ VolumeKeyProtectorID = @('{11111111-2222-3333-4444-555555555555}') }; return
      }
      [pscustomobject]@{
        ReturnValue = [uint32]0
        VolumeKeyProtectorID = @('{11111111-2222-3333-4444-555555555555}')
      }; return
    }
    'GetKeyProtectorFriendlyName' {
      if ($script:scenario -eq 'missing-friendly-name-return-value') {
        [pscustomobject]@{ FriendlyName = 'VaultDrop:VDEK1:__FINGERPRINT__' }; return
      }
      [pscustomobject]@{
        ReturnValue = [uint32]0
        FriendlyName = 'VaultDrop:VDEK1:__FINGERPRINT__'
      }; return
    }
    default { throw "unexpected WMI method: $MethodName" }
  }
}
"""
            .Replace("__SCENARIO__", scenario, StringComparison.Ordinal)
            .Replace("__FINGERPRINT__", fingerprint, StringComparison.Ordinal);
    }

    [Fact]
    public void NoScriptMethodAcceptsASecret()
    {
        // Structural guarantee: passwords cannot end up in an argument string,
        // because no script builder even has a parameter for one.
        foreach (var m in typeof(VaultScripts).GetMethods(BindingFlags.Public | BindingFlags.Static))
            foreach (var p in m.GetParameters())
                Assert.DoesNotContain("password", p.Name!, StringComparison.OrdinalIgnoreCase);
    }

    [Fact]
    public void PasswordScripts_ReadExactBinaryInputWithoutCreatingAPlaintextString()
    {
        foreach (var script in new[]
                 {
                     VaultScripts.Unlock("V:"),
                     VaultScripts.AddPasswordProtector("V:"),
                     VaultScripts.EnableBitLocker("V:"),
                 })
        {
            Assert.Contains("[Console]::OpenStandardInput()", script);
            Assert.Contains("$inputStream.Read(", script);
            Assert.Contains("$inputStream.ReadByte()", script);
            Assert.Contains("AppendChar", script);
            Assert.Contains("[Array]::Clear", script);
            Assert.Contains(".Dispose()", script);
            Assert.DoesNotContain("ReadLine", script, StringComparison.OrdinalIgnoreCase);
            Assert.DoesNotContain("ConvertTo-SecureString", script,
                StringComparison.OrdinalIgnoreCase);
        }

        Assert.Contains("[Console]::In.ReadLine()", VaultScripts.UnlockWithRecovery("V:"));
    }

    [Fact]
    public void RecoveryUnlock_UsesRecoveryProtectorWithoutEmbeddingTheKey()
    {
        const string recovery = "111111-222222-333333-444444-555555-666666-777777-888888";
        var script = VaultScripts.UnlockWithRecovery("V:");

        Assert.Contains("-RecoveryPassword $recovery", script);
        Assert.DoesNotContain(recovery, script);
    }

    [Fact]
    public void AddDevicePasswordProtector_ReadsSecretFromStdinAndReturnsItsId()
    {
        var script = VaultScripts.AddPasswordProtector("V:");

        Assert.Contains("[Console]::OpenStandardInput()", script);
        Assert.Contains("Add-BitLockerKeyProtector", script);
        Assert.Contains("PasswordProtector", script);
        Assert.Contains("deviceProtectorId", script);
    }

    [Fact]
    public async Task PasswordUnlock_AcceptsExactly64RawUppercaseHexBytes()
    {
        var fixture = """
function Get-BitLockerVolume {
  [CmdletBinding()]
  param([string]$MountPoint)
  [pscustomobject]@{ LockStatus = 'Locked' }
}
function Unlock-BitLocker {
  [CmdletBinding()]
  param([string]$MountPoint, [Security.SecureString]$Password)
  if ($Password.Length -ne 64) { throw 'unexpected secure password length' }
}
""";

        var result = await RunBinaryScriptAsync(
            fixture + Environment.NewLine + VaultScripts.Unlock("V:"),
            Encoding.ASCII.GetBytes(ValidLegacyPassword));

        Assert.True(result.Ok, result.StdErr);
        Assert.Contains("\"ok\":true", result.StdOut);
    }

    [Theory]
    [InlineData("0123456789ABCDEF")]
    [InlineData("0123456789ABCDEF0123456789ABCDEF0123456789ABCDEF0123456789ABCDE")]
    [InlineData("0123456789ABCDEF0123456789ABCDEF0123456789ABCDEF0123456789ABCDEFF")]
    [InlineData("0123456789abcdef0123456789ABCDEF0123456789ABCDEF0123456789ABCDEF")]
    [InlineData("G123456789ABCDEF0123456789ABCDEF0123456789ABCDEF0123456789ABCDEF")]
    public async Task PasswordUnlock_RejectsMalformedBinaryInputBeforeCallingBitLocker(
        string input)
    {
        var fixture = """
function Get-BitLockerVolume { throw 'BitLocker must not be called' }
function Unlock-BitLocker { throw 'BitLocker must not be called' }
""";

        var result = await RunBinaryScriptAsync(
            fixture + Environment.NewLine + VaultScripts.Unlock("V:"),
            Encoding.ASCII.GetBytes(input));

        Assert.False(result.Ok);
        Assert.Contains("exactly 64 uppercase hexadecimal characters", result.StdErr,
            StringComparison.OrdinalIgnoreCase);
        Assert.DoesNotContain("BitLocker must not be called", result.StdErr);
    }

    [Fact]
    public async Task PasswordScripts_ParseAsValidWindowsPowerShell()
    {
        foreach (var script in new[]
                 {
                     VaultScripts.Unlock("V:"),
                     VaultScripts.AddPasswordProtector("V:"),
                     VaultScripts.EnableBitLocker("V:"),
                     VaultScripts.UnlockWithTextPassword("V:"),
                     VaultScripts.AddPasswordProtectorWithTextPassword("V:"),
                     VaultScripts.EnableBitLockerWithTextPassword("V:"),
                 })
        {
            var result = await ParseScriptAsync(script);
            Assert.True(result.Ok, result.StdErr);
        }
    }

    [Fact]
    public void ExternalKeyProtector_UsesWmiInMemoryAndNeverWritesABearerKeyFile()
    {
        var method = typeof(VaultScripts).GetMethod("AddExternalKeyProtector",
            BindingFlags.Public | BindingFlags.Static);

        Assert.NotNull(method);
        var script = Assert.IsType<string>(method.Invoke(null, ["V:"]));
        Assert.Contains("[Console]::OpenStandardInput()", script);
        Assert.Contains("$inputStream.Read(", script);
        Assert.Contains("$inputStream.ReadByte()", script);
        Assert.Contains("ProtectKeyWithExternalKey", script);
        Assert.Contains("ExternalKey = $externalKey", script);
        Assert.Contains("ReturnValue", script);
        Assert.Contains("VolumeKeyProtectorID", script);
        Assert.Contains("[Array]::Clear", script);
        Assert.DoesNotContain("SaveExternalKeyToFile", script);
        Assert.DoesNotContain("RecoveryKeyPath", script);
        Assert.DoesNotContain(".bek", script, StringComparison.OrdinalIgnoreCase);
        Assert.DoesNotContain("Set-Content", script, StringComparison.OrdinalIgnoreCase);
        Assert.DoesNotContain("Out-File", script, StringComparison.OrdinalIgnoreCase);
        Assert.DoesNotContain("ReadLine", script, StringComparison.OrdinalIgnoreCase);
        Assert.DoesNotContain("Base64", script, StringComparison.OrdinalIgnoreCase);
    }

    [Fact]
    public async Task ExternalKeyProtector_AcceptsExactly32RawBytes()
    {
        var input = Enumerable.Range(0, 32).Select(value => (byte)value).ToArray();
        const string fakeMethods = """
function Invoke-CimMethod {
  [CmdletBinding()]
  param($InputObject, [string]$MethodName, [hashtable]$Arguments)
  switch ($MethodName) {
    'GetKeyProtectors' {
      [pscustomobject]@{ ReturnValue = [uint32]0; VolumeKeyProtectorID = @() }
      return
    }
    'ProtectKeyWithExternalKey' {
      $actual = [BitConverter]::ToString([byte[]]$Arguments.ExternalKey).Replace('-', '')
      if ($actual -ne '000102030405060708090A0B0C0D0E0F101112131415161718191A1B1C1D1E1F') {
        throw "wrong external key: $actual"
      }
      [pscustomobject]@{
        ReturnValue = [uint32]0
        VolumeKeyProtectorID = '{11111111-2222-3333-4444-555555555555}'
      }
      return
    }
    default { throw "unexpected WMI method: $MethodName" }
  }
}
""";

        var result = await RunBinaryScriptAsync(
            FakeVolume + fakeMethods + VaultScripts.AddExternalKeyProtector("V:"), input);

        Assert.True(result.Ok, result.StdErr);
        Assert.Contains("{11111111-2222-3333-4444-555555555555}", result.StdOut);
    }

    [Fact]
    public async Task ExternalKeyProtector_RejectsAProtectResultWithoutReturnValue()
    {
        var input = Enumerable.Range(0, 32).Select(value => (byte)value).ToArray();
        const string fakeMethods = """
function Invoke-CimMethod {
  [CmdletBinding()]
  param($InputObject, [string]$MethodName, [hashtable]$Arguments)
  switch ($MethodName) {
    'GetKeyProtectors' {
      [pscustomobject]@{ ReturnValue = [uint32]0; VolumeKeyProtectorID = @() }; return
    }
    'ProtectKeyWithExternalKey' {
      [pscustomobject]@{ VolumeKeyProtectorID = '{11111111-2222-3333-4444-555555555555}' }; return
    }
    default { throw "unexpected WMI method: $MethodName" }
  }
}
""";

        var result = await RunBinaryScriptAsync(
            FakeVolume + fakeMethods + VaultScripts.AddExternalKeyProtector("V:"), input);

        Assert.False(result.Ok,
            "a missing WMI ReturnValue must not be cast to zero and accepted as success");
    }

    [Theory]
    [InlineData(31)]
    [InlineData(33)]
    public async Task ExternalKeyProtector_RejectsAnythingOtherThanExactly32RawBytes(int length)
    {
        var result = await RunBinaryScriptAsync(
            FakeVolume + VaultScripts.AddExternalKeyProtector("V:"), new byte[length]);

        Assert.False(result.Ok);
        Assert.Contains("exactly 32 bytes", result.StdErr, StringComparison.OrdinalIgnoreCase);
    }

    [Fact]
    public void ExternalKeyProtector_ReusesTheExactKeyFingerprintBeforeAdding()
    {
        var script = VaultScripts.AddExternalKeyProtector("V:");
        var lookup = script.IndexOf("GetKeyProtectorFriendlyName", StringComparison.Ordinal);
        var add = script.IndexOf("-MethodName 'ProtectKeyWithExternalKey'", StringComparison.Ordinal);

        Assert.Contains("SHA256", script);
        Assert.Contains("VaultDrop:VDEK1:", script);
        Assert.Contains("GetKeyProtectors", script);
        Assert.True(lookup >= 0, "existing ExternalKey friendly names must be inspected");
        Assert.True(add > lookup, "the exact fingerprint must be resolved before adding");
        Assert.Contains("$matchingProtectorIds.Count -gt 1", script);
        Assert.Contains("reused = $true", script);
    }

    [Fact]
    public void ExternalKeyUnlock_UsesWmiInMemoryAndReportsTheReturnCode()
    {
        var method = typeof(VaultScripts).GetMethod("UnlockWithExternalKey",
            BindingFlags.Public | BindingFlags.Static);

        Assert.NotNull(method);
        var script = Assert.IsType<string>(method.Invoke(null, ["V:"]));
        Assert.Contains("[Console]::OpenStandardInput()", script);
        Assert.Contains("$inputStream.Read(", script);
        Assert.Contains("$inputStream.ReadByte()", script);
        Assert.Contains("UnlockWithExternalKey", script);
        Assert.Contains("ExternalKey = $externalKey", script);
        Assert.Contains("returnValue", script);
        Assert.Contains("[Array]::Clear", script);
        Assert.DoesNotContain("GetExternalKeyFromFile", script);
        Assert.DoesNotContain("RecoveryKeyPath", script);
        Assert.DoesNotContain(".bek", script, StringComparison.OrdinalIgnoreCase);
        Assert.DoesNotContain("ReadLine", script, StringComparison.OrdinalIgnoreCase);
        Assert.DoesNotContain("Base64", script, StringComparison.OrdinalIgnoreCase);
    }

    [Fact]
    public async Task ExternalKeyUnlock_UsesTheExact32RawBytes()
    {
        var input = Enumerable.Range(0, 32).Select(value => (byte)value).ToArray();
        var fingerprint = Convert.ToHexString(SHA256.HashData(input));
        var fakeMethods = """
$script:lockStatusCalls = 0
function Invoke-CimMethod {
  [CmdletBinding()]
  param($InputObject, [string]$MethodName, [hashtable]$Arguments)
  switch ($MethodName) {
    'GetLockStatus' {
      $script:lockStatusCalls++
      $lockStatus = if ($script:lockStatusCalls -eq 1) { [uint32]1 } else { [uint32]0 }
      [pscustomobject]@{ ReturnValue = [uint32]0; LockStatus = $lockStatus }
      return
    }
    'UnlockWithExternalKey' {
      $actual = [BitConverter]::ToString([byte[]]$Arguments.ExternalKey).Replace('-', '')
      if ($actual -ne '000102030405060708090A0B0C0D0E0F101112131415161718191A1B1C1D1E1F') {
        throw "wrong external key: $actual"
      }
      [pscustomobject]@{ ReturnValue = [uint32]0 }
      return
    }
    'GetKeyProtectors' {
      [pscustomobject]@{
        ReturnValue = [uint32]0
        VolumeKeyProtectorID = @('{11111111-2222-3333-4444-555555555555}')
      }
      return
    }
    'GetKeyProtectorFriendlyName' {
      [pscustomobject]@{
        ReturnValue = [uint32]0
        FriendlyName = 'VaultDrop:VDEK1:__FINGERPRINT__'
      }
      return
    }
    default { throw "unexpected WMI method: $MethodName" }
  }
}
""".Replace("__FINGERPRINT__", fingerprint, StringComparison.Ordinal);

        var result = await RunBinaryScriptAsync(
            FakeVolume + fakeMethods + VaultScripts.UnlockWithExternalKey("V:"), input);

        Assert.True(result.Ok, result.StdErr);
        Assert.Contains("\"ok\":true", result.StdOut);
        Assert.Contains("{11111111-2222-3333-4444-555555555555}", result.StdOut);
    }

    [Theory]
    [InlineData("missing-initial-status")]
    [InlineData("invalid-initial-lock-status")]
    [InlineData("missing-unlock-return-value")]
    [InlineData("missing-verified-lock-status")]
    [InlineData("missing-list-return-value")]
    [InlineData("missing-friendly-name-return-value")]
    public async Task ExternalKeyUnlock_RejectsMalformedWmiResults(string scenario)
    {
        var input = Enumerable.Range(0, 32).Select(value => (byte)value).ToArray();

        var result = await RunBinaryScriptAsync(
            FakeVolume + UnlockWmiFixture(input, scenario) +
            VaultScripts.UnlockWithExternalKey("V:"), input);

        Assert.False(result.Ok,
            $"malformed WMI scenario '{scenario}' must fail closed instead of returning success");
    }

    [Fact]
    public void ExternalKeyUnlock_VerifiesTheVaultIsActuallyUnlockedAfterWmiSuccess()
    {
        var script = VaultScripts.UnlockWithExternalKey("V:");
        var unlock = script.IndexOf("-MethodName 'UnlockWithExternalKey'", StringComparison.Ordinal);
        var postcondition = script.LastIndexOf("-MethodName 'GetLockStatus'", StringComparison.Ordinal);

        Assert.True(unlock >= 0, "the external-key unlock call must be present");
        Assert.True(postcondition > unlock, "lock status must be checked after WMI reports success");
        Assert.Contains("VaultDrop:VDEK1:", script);
        Assert.Contains("GetKeyProtectorFriendlyName", script);
        Assert.Contains("deviceProtectorId", script);
    }

    [Fact]
    public void ProvisioningRecoveryScripts_RetrieveBeforeGeneratingAReplacement()
    {
        var inspect = VaultScripts.GetProvisioningProtectors("V:");
        var add = VaultScripts.AddRecoveryProtector("V:");

        Assert.Contains("$device.Count -ne 1", inspect);
        Assert.Contains("RecoveryPassword", inspect);
        Assert.Contains("recoveryPassword", inspect);
        Assert.Contains("-RecoveryPasswordProtector", add);
        Assert.Contains("recoveryProtectorId", add);
        Assert.DoesNotContain("ReadLine", add);
    }

    [Fact]
    public void RemoveDeviceProtector_IsIdempotentAndAcceptsOnlyABitLockerGuid()
    {
        const string protectorId = "{11111111-2222-3333-4444-555555555555}";
        var script = VaultScripts.RemoveKeyProtector("V:", protectorId);

        Assert.Contains("Remove-BitLockerKeyProtector", script);
        Assert.Contains(protectorId, script);
        Assert.Contains("if ($protector)", script);
        Assert.Contains("ExternalKey", script);
        Assert.Contains("RecoveryPassword", script);
        Assert.Throws<ArgumentException>(() =>
            VaultScripts.RemoveKeyProtector("V:", "'; Clear-Disk; #"));
    }

    [Fact]
    public void Status_QueriesImageThenBitLocker()
    {
        var s = VaultScripts.Status(@"C:\v\vault.vhdx");
        Assert.Contains(@"Get-DiskImage -ImagePath 'C:\v\vault.vhdx'", s);
        Assert.Contains("Get-BitLockerVolume", s);
        Assert.Contains("ConvertTo-Json", s);
    }

    [Fact]
    public void Paths_WithSingleQuotes_AreEscaped()
    {
        var s = VaultScripts.Mount(@"C:\it's\vault.vhdx");
        Assert.Contains(@"'C:\it''s\vault.vhdx'", s);
    }

    [Fact]
    public void DiskpartCreate_BuildsExpandableVdisk()
    {
        var s = VaultScripts.DiskpartCreate(@"C:\v\vault.vhdx", 500);
        Assert.Contains("create vdisk file=\"C:\\v\\vault.vhdx\" maximum=500 type=expandable", s);
        Assert.Contains("attach vdisk", s);
    }

    [Theory]
    [InlineData("C:\\vault\"\r\nselect disk 0\r\nclean\r\nrem.vhdx")]
    [InlineData("C:\\vault\nattach vdisk.vhdx")]
    [InlineData("\\\\?\\C:\\vault.vhdx")]
    public void DiskpartCreate_RejectsPathsThatCanEscapeTheFileArgument(string path)
    {
        Assert.Throws<ArgumentException>(() => VaultScripts.DiskpartCreate(path, 500));
    }

    [Fact]
    public void EnableBitLocker_UsesApprovedAlgorithm()
    {
        var s = VaultScripts.EnableBitLocker("V:");
        Assert.Contains("-EncryptionMethod XtsAes256", s);
        Assert.Contains("-UsedSpaceOnly", s);
        Assert.Contains("RecoveryPasswordProtector", s);
    }

    [Fact]
    public void Lock_ForceDismountsThenDetaches()
    {
        var s = VaultScripts.Lock("V:", @"C:\v\vault.vhdx");
        Assert.Contains("Lock-BitLocker", s);
        Assert.Contains("-ForceDismount", s);
        Assert.Contains("Dismount-DiskImage", s);
    }

    [Fact]
    public void Lock_StillDetachesWhenBitLockerLookupThrows()
    {
        // A missing/unencrypted volume must not stop the detach: without the
        // try/catch the whole script aborts and the vhdx stays attached.
        var s = VaultScripts.Lock("V:", @"C:\v\vault.vhdx");
        var catchIndex = s.IndexOf("} catch {", StringComparison.Ordinal);
        var dismountIndex = s.IndexOf("Dismount-DiskImage", StringComparison.Ordinal);
        Assert.True(catchIndex >= 0, "BitLocker lookup must be guarded");
        Assert.True(dismountIndex > catchIndex, "detach must run after the guarded block");
    }

    [Fact]
    public void Mount_NeverLettersALockedVolume()
    {
        // A locked volume with a drive letter makes Windows raise its own
        // BitLocker prompt, which competes with ours for the user's password.
        var s = VaultScripts.Mount(@"C:\v\vault.vhdx");
        Assert.Contains("-NoDriveLetter", s);
        Assert.DoesNotContain("Set-Partition", s);
        Assert.Contains("AccessPaths", s); // returns a volume path to unlock against
    }

    [Fact]
    public void Mount_IsIdempotent_ForAnAlreadyAttachedVault()
    {
        var s = VaultScripts.Mount(@"C:\v\vault.vhdx");
        var guard = s.IndexOf("$img.Attached", StringComparison.Ordinal);
        var mount = s.IndexOf("Mount-DiskImage", StringComparison.Ordinal);
        Assert.True(guard >= 0 && guard < mount, "attaching must be guarded by an attached check");
    }

    [Fact]
    public void AssignDriveLetter_PicksAFreeLetterAndReturnsIt()
    {
        var s = VaultScripts.AssignDriveLetter(@"C:\v\vault.vhdx");
        Assert.Contains("Set-Partition", s);
        Assert.Contains("-NewDriveLetter", s);
        Assert.Contains("drive =", s);
    }

    [Fact]
    public void Unlock_TreatsAnAlreadyOpenVaultAsSuccess()
    {
        // The user may have answered Windows' own prompt first; re-unlocking
        // would then error on an operation that actually succeeded.
        var s = VaultScripts.Unlock("V:");
        var check = s.IndexOf("LockStatus -eq 'Unlocked'", StringComparison.Ordinal);
        var unlock = s.IndexOf("Unlock-BitLocker", StringComparison.Ordinal);
        Assert.True(check >= 0 && check < unlock, "must short-circuit before calling Unlock-BitLocker");
    }

    [Fact]
    public void Detach_OnlyDismounts_NoBitLockerCalls()
    {
        var s = VaultScripts.Detach(@"C:\v\vault.vhdx");
        Assert.Contains("Dismount-DiskImage", s);
        Assert.DoesNotContain("BitLocker", s);
    }
}
