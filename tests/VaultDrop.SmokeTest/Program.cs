// VaultDrop engine smoke test: exercises the full vault lifecycle against
// REAL BitLocker with a throwaway vault. Run elevated for the real smoke.
// Pass --self-test to verify the cleanup control flow without elevation.
using System.Security.Cryptography;
using VaultDrop.Core.Engine;
using VaultDrop.Core.Files;

if (args.Length == 1
    && string.Equals(args[0], "--self-test", StringComparison.OrdinalIgnoreCase))
{
    Environment.ExitCode = await SmokeLifecycleSelfTest.RunAsync();
    return;
}

SmokeRunOptions options;
try
{
    options = SmokeRunOptions.Parse(args);
}
catch (ArgumentException ex)
{
    Console.Error.WriteLine(ex.Message);
    Environment.ExitCode = 64;
    return;
}

// Single instance only: two racing copies could target the same test folder.
using var mutex = new Mutex(true, @"Global\VaultDropSmokeTest", out var isOnlyInstance);
if (!isOnlyInstance)
{
    Console.Error.WriteLine("Another VaultDrop smoke test is already running.");
    Environment.ExitCode = 2;
    return;
}

var testDir = options.WorkDirectory;
var vhd = Path.Combine(testDir, $"smoke-vault-{DateTime.Now:HHmmss}.vhdx");
var logPath = Path.Combine(testDir, "smoke.log");
var sourceFile = Path.Combine(testDir, "secret-codes.txt");
var fakeContents = "2FA backup codes: 111111 222222 333333";
var originalWorkingDirectory = Environment.CurrentDirectory;

Directory.CreateDirectory(testDir);
File.WriteAllText(logPath, "");
// Any accidental relative bearer-key output now lands in the disposable test
// folder, where the smoke can detect and remove it.
Environment.CurrentDirectory = testDir;

void Log(string message)
{
    var line = $"[{DateTime.Now:HH:mm:ss}] {message}";
    Console.WriteLine(line);
    File.AppendAllText(logPath, line + "\r\n");
}

var engine = new VaultEngine(new ProcessRunner());
var password = Enumerable.Repeat('A', 64).ToArray();
var wrongPassword = Enumerable.Repeat('B', 64).ToArray();
var externalKeyOne = new byte[32];
var externalKeyTwo = new byte[32];
RandomNumberGenerator.Fill(externalKeyOne);
do
{
    RandomNumberGenerator.Fill(externalKeyTwo);
} while (CryptographicOperations.FixedTimeEquals(externalKeyOne, externalKeyTwo));

var baselineBekFiles = Directory
    .EnumerateFiles(testDir, "*.bek", SearchOption.AllDirectories)
    .Select(Path.GetFullPath)
    .ToHashSet(StringComparer.OrdinalIgnoreCase);

string recoveryPassword = "";
string originalPasswordProtectorId = "";
string externalProtectorOneId = "";
string externalProtectorTwoId = "";
var recoveryProtectorIds = new HashSet<string>(StringComparer.OrdinalIgnoreCase);

async Task Step(string name, Func<Task> action)
{
    Log($"START {name}");
    try
    {
        await action();
        Log($"PASS  {name}");
    }
    catch (Exception ex)
    {
        Log($"FAIL  {name}: {ex.Message}");
        if (ex is VaultOperationException vaultError)
            Log($"      detail: {vaultError.Detail}");
        throw;
    }
}

// Best-effort sweep of orphans from earlier interrupted runs. It first uses
// the normal engine lifecycle, then diskpart as a narrowly scoped fallback.
async Task<bool> TryDestroy(string path)
{
    if (!File.Exists(path)) return true;

    try
    {
        var status = await engine.GetStatusAsync(path);
        if (status.State == VaultState.Unlocked && !string.IsNullOrWhiteSpace(status.Drive))
            await engine.LockAsync(status.Drive, path);
        else
            await engine.DetachAsync(path);
    }
    catch
    {
        try { await engine.DetachAsync(path); } catch { }
    }

    for (var attempt = 1; attempt <= 4; attempt++)
    {
        try
        {
            File.Delete(path);
            return !File.Exists(path);
        }
        catch (IOException)
        {
            try
            {
                await new ProcessRunner().RunAsync("diskpart.exe", "",
                    stdin: $"select vdisk file=\"{path}\"\r\ndetach vdisk\r\n");
            }
            catch { }
            await Task.Delay(1000);
        }
        catch (UnauthorizedAccessException)
        {
            return false;
        }
    }

    return false;
}

static void RequireProtector(
    IReadOnlyList<BitLockerKeyProtector> protectors,
    string id,
    string type)
{
    var matches = protectors.Where(item =>
        string.Equals(item.Id, id, StringComparison.OrdinalIgnoreCase)
        && string.Equals(item.Type, type, StringComparison.OrdinalIgnoreCase)).ToArray();
    if (matches.Length != 1)
        throw new Exception($"expected exactly one {type} protector '{id}', found {matches.Length}");
}

static void RequireProtectorAbsent(
    IReadOnlyList<BitLockerKeyProtector> protectors,
    string id)
{
    if (protectors.Any(item => string.Equals(item.Id, id, StringComparison.OrdinalIgnoreCase)))
        throw new Exception($"retired protector '{id}' is still present");
}

void RequireRecoveryUnchanged(IReadOnlyList<BitLockerKeyProtector> protectors)
{
    var current = protectors
        .Where(item => string.Equals(item.Type, "RecoveryPassword", StringComparison.OrdinalIgnoreCase))
        .Select(item => item.Id)
        .ToHashSet(StringComparer.OrdinalIgnoreCase);
    if (recoveryProtectorIds.Count == 0 || !current.SetEquals(recoveryProtectorIds))
        throw new Exception("the recovery protector set changed during device enrolment or retirement");
}

void RequireFakeFileIntact(string drive)
{
    var storedPath = Path.Combine(drive + @"\", Path.GetFileName(sourceFile));
    var actual = File.ReadAllText(storedPath);
    if (!string.Equals(actual, fakeContents, StringComparison.Ordinal))
        throw new Exception("stored fake 2FA file content mismatch");
}

void RequireNoNewBekFiles(string? mountedDrive = null)
{
    var newTestFiles = Directory
        .EnumerateFiles(testDir, "*.bek", SearchOption.AllDirectories)
        .Select(Path.GetFullPath)
        .Where(path => !baselineBekFiles.Contains(path))
        .ToArray();
    if (newTestFiles.Length != 0)
        throw new Exception($"an external bearer-key file was written: {string.Join(", ", newTestFiles)}");

    if (!string.IsNullOrWhiteSpace(mountedDrive))
    {
        var vaultBekFiles = Directory
            .EnumerateFiles(mountedDrive + @"\", "*.bek", SearchOption.TopDirectoryOnly)
            .ToArray();
        if (vaultBekFiles.Length != 0)
            throw new Exception($"a .bek file was written inside the vault: {string.Join(", ", vaultBekFiles)}");
    }
}

async Task RunSmokeBodyAsync()
{
    await Step("sweep orphaned test vaults", async () =>
    {
        var sweepDirectories = options.DiscoverPriorRunDirectories()
            .Append(testDir);
        foreach (var directory in sweepDirectories)
        {
            await SmokeLifecycle.RequireAllRemovedAsync(
                Directory.GetFiles(
                    directory, "smoke-vault*.vhdx", SearchOption.TopDirectoryOnly),
                TryDestroy,
                (old, gone) => Log(
                    $"      {Path.GetFileName(directory)}\\{Path.GetFileName(old)}: " +
                    (gone ? "removed" : "still attached")));
        }
    });

    await Step("create vault (500 MB, XTS-AES 256)", async () =>
    {
        var created = await engine.CreateVaultWithMetadataAsync(vhd, 500, password.AsMemory(),
            new Progress<string>(stage => Log($"      stage: {stage}")));
        recoveryPassword = created.RecoveryPassword;
        originalPasswordProtectorId = created.DeviceProtectorId ?? "";
        if (string.IsNullOrWhiteSpace(recoveryPassword) || !recoveryPassword.Contains('-'))
            throw new Exception("BitLocker returned an unexpected recovery password format.");
        if (!Guid.TryParseExact(originalPasswordProtectorId, "B", out _))
            throw new Exception("BitLocker did not return the first device protector ID");
        Log($"      recovery key format OK ({recoveryPassword.Length} chars)");
        Log($"      first device protector: {originalPasswordProtectorId}");
    });

    await Step("status is Locked after create", async () =>
    {
        var status = await engine.GetStatusAsync(vhd);
        if (status.State != VaultState.Locked)
            throw new Exception($"expected Locked, got {status.State}");
    });

    var drive = "";
    await Step("mount without assigning a drive letter", async () =>
    {
        drive = await engine.MountAsync(vhd);
        Log($"      unlock handle: {drive}");
        if (!drive.StartsWith(@"\\?\Volume", StringComparison.OrdinalIgnoreCase))
            throw new Exception($"locked vault was lettered too early: '{drive}'");
    });

    await Step("status is MountedLocked", async () =>
    {
        var status = await engine.GetStatusAsync(vhd);
        if (status.State != VaultState.MountedLocked)
            throw new Exception($"expected MountedLocked, got {status.State}");
    });

    await Step("wrong password is rejected", async () =>
    {
        try
        {
            await engine.UnlockAsync(drive, wrongPassword.AsMemory());
            throw new Exception("wrong password was accepted");
        }
        catch (WrongPasswordException)
        {
            // This is the expected boundary.
        }
    });

    await Step("original password unlocks", async () =>
    {
        await engine.UnlockAsync(drive, password.AsMemory());
    });

    await Step("drive letter is assigned only after unlocking", async () =>
    {
        drive = await engine.AssignDriveLetterAsync(vhd);
        Log($"      mounted at {drive}");
        if (!drive.EndsWith(':')) throw new Exception($"bad drive '{drive}'");
    });

    await Step("a second unlock call on an open vault is harmless", async () =>
    {
        await engine.UnlockAsync(drive, password.AsMemory());
    });

    await Step("status is Unlocked with free space", async () =>
    {
        var status = await engine.GetStatusAsync(vhd);
        if (status.State != VaultState.Unlocked)
            throw new Exception($"expected Unlocked, got {status.State}");
        Log($"      free: {status.FreeBytes} bytes");
    });

    await Step("copy a fake 2FA file in with verification", async () =>
    {
        File.WriteAllText(sourceFile, fakeContents);
        var results = await new CopyService().CopyAsync([sourceFile], drive + @"\", move: false);
        var result = results.Single();
        if (!result.Verified) throw new Exception($"copy not verified: {result.Error}");
        RequireFakeFileIntact(drive);
        Log($"      {result.Bytes} bytes verified into {result.Dest}");
    });

    await Step("baseline recovery protector is recorded", async () =>
    {
        var protectors = await engine.GetKeyProtectorsAsync(drive);
        RequireProtector(protectors, originalPasswordProtectorId, "Password");
        recoveryProtectorIds = protectors
            .Where(item => string.Equals(item.Type, "RecoveryPassword", StringComparison.OrdinalIgnoreCase))
            .Select(item => item.Id)
            .ToHashSet(StringComparer.OrdinalIgnoreCase);
        if (recoveryProtectorIds.Count == 0)
            throw new Exception("the created vault has no recovery protector");
        Log($"      recovery protectors: {string.Join(", ", recoveryProtectorIds)}");
    });

    await Step("lock and detach", () => engine.LockAsync(drive, vhd));

    await Step("status is Locked and the drive letter is gone", async () =>
    {
        var status = await engine.GetStatusAsync(vhd);
        if (status.State != VaultState.Locked)
            throw new Exception($"expected Locked, got {status.State}");
        if (Directory.Exists(drive + @"\"))
            throw new Exception("drive is still accessible after lock");
    });

    await Step("recovery unlock adds two independent in-memory external keys", async () =>
    {
        var handle = await engine.MountAsync(vhd);
        await engine.UnlockWithRecoveryAsync(handle, recoveryPassword);
        drive = await engine.AssignDriveLetterAsync(vhd);
        RequireFakeFileIntact(drive);

        externalProtectorOneId = await engine.AddExternalKeyProtectorAsync(drive, externalKeyOne);
        externalProtectorTwoId = await engine.AddExternalKeyProtectorAsync(drive, externalKeyTwo);
        if (string.Equals(externalProtectorOneId, externalProtectorTwoId,
                StringComparison.OrdinalIgnoreCase)
            || string.Equals(externalProtectorOneId, originalPasswordProtectorId,
                StringComparison.OrdinalIgnoreCase)
            || string.Equals(externalProtectorTwoId, originalPasswordProtectorId,
                StringComparison.OrdinalIgnoreCase))
            throw new Exception("BitLocker did not return three distinct device protector IDs");

        var protectors = await engine.GetKeyProtectorsAsync(drive);
        RequireProtector(protectors, originalPasswordProtectorId, "Password");
        RequireProtector(protectors, externalProtectorOneId, "ExternalKey");
        RequireProtector(protectors, externalProtectorTwoId, "ExternalKey");
        RequireRecoveryUnchanged(protectors);
        RequireNoNewBekFiles(drive);
        Log($"      external protector one: {externalProtectorOneId}");
        Log($"      external protector two: {externalProtectorTwoId}");
        await engine.LockAsync(drive, vhd);
    });

    await Step("first external key independently unlocks after a full lock", async () =>
    {
        var handle = await engine.MountAsync(vhd);
        await engine.UnlockWithExternalKeyAsync(handle, externalKeyOne);
        drive = await engine.AssignDriveLetterAsync(vhd);
        RequireFakeFileIntact(drive);
        RequireRecoveryUnchanged(await engine.GetKeyProtectorsAsync(drive));
        RequireNoNewBekFiles(drive);
        await engine.LockAsync(drive, vhd);
    });

    await Step("second external key unlocks and only the original password protector is retired", async () =>
    {
        var handle = await engine.MountAsync(vhd);
        await engine.UnlockWithExternalKeyAsync(handle, externalKeyTwo);
        drive = await engine.AssignDriveLetterAsync(vhd);
        RequireFakeFileIntact(drive);

        await engine.RemoveKeyProtectorAsync(drive, originalPasswordProtectorId);
        var protectors = await engine.GetKeyProtectorsAsync(drive);
        RequireProtectorAbsent(protectors, originalPasswordProtectorId);
        RequireProtector(protectors, externalProtectorOneId, "ExternalKey");
        RequireProtector(protectors, externalProtectorTwoId, "ExternalKey");
        RequireRecoveryUnchanged(protectors);
        await engine.LockAsync(drive, vhd);
    });

    await Step("first external key still unlocks, then its exact protector is retired", async () =>
    {
        var handle = await engine.MountAsync(vhd);
        await engine.UnlockWithExternalKeyAsync(handle, externalKeyOne);
        drive = await engine.AssignDriveLetterAsync(vhd);
        RequireFakeFileIntact(drive);

        await engine.RemoveKeyProtectorAsync(drive, externalProtectorOneId);
        var protectors = await engine.GetKeyProtectorsAsync(drive);
        RequireProtectorAbsent(protectors, originalPasswordProtectorId);
        RequireProtectorAbsent(protectors, externalProtectorOneId);
        RequireProtector(protectors, externalProtectorTwoId, "ExternalKey");
        RequireRecoveryUnchanged(protectors);
        await engine.LockAsync(drive, vhd);
    });

    await Step("retired key is rejected and the remaining external key still unlocks", async () =>
    {
        var handle = await engine.MountAsync(vhd);
        try
        {
            await engine.UnlockWithExternalKeyAsync(handle, externalKeyOne);
            throw new Exception("a retired external key unlocked the vault");
        }
        catch (BitLockerWmiResultException ex)
        {
            Console.WriteLine($"  Retired-key WMI result: 0x{ex.ReturnValue:X8}");
        }

        await engine.UnlockWithExternalKeyAsync(handle, externalKeyTwo);
        drive = await engine.AssignDriveLetterAsync(vhd);
        RequireFakeFileIntact(drive);
        var protectors = await engine.GetKeyProtectorsAsync(drive);
        RequireProtector(protectors, externalProtectorTwoId, "ExternalKey");
        RequireRecoveryUnchanged(protectors);
        RequireNoNewBekFiles(drive);
        await engine.LockAsync(drive, vhd);
    });

    await Step("recovery still unlocks after device protector retirement", async () =>
    {
        var handle = await engine.MountAsync(vhd);
        await engine.UnlockWithRecoveryAsync(handle, recoveryPassword);
        drive = await engine.AssignDriveLetterAsync(vhd);
        RequireFakeFileIntact(drive);
        var protectors = await engine.GetKeyProtectorsAsync(drive);
        RequireProtector(protectors, externalProtectorTwoId, "ExternalKey");
        RequireRecoveryUnchanged(protectors);
        RequireNoNewBekFiles(drive);
        await engine.LockAsync(drive, vhd);
    });

    RequireNoNewBekFiles();
}

async Task CleanupSmokeAsync()
{
    Log("START unconditional cleanup");
    var errors = new List<string>();
    try
    {
        if (!await TryDestroy(vhd) || File.Exists(vhd))
            errors.Add("the disposable test vault could not be detached and removed");

        try
        {
            if (File.Exists(sourceFile)) File.Delete(sourceFile);
        }
        catch (Exception ex)
        {
            errors.Add($"the fake source file could not be removed: {ex.Message}");
        }

        var unexpectedBekFiles = Directory
            .EnumerateFiles(testDir, "*.bek", SearchOption.AllDirectories)
            .Select(Path.GetFullPath)
            .Where(path => !baselineBekFiles.Contains(path))
            .ToArray();
        foreach (var unexpectedBekFile in unexpectedBekFiles)
        {
            errors.Add($"an unexpected bearer-key file was created: {unexpectedBekFile}");
            try { File.Delete(unexpectedBekFile); }
            catch (Exception ex)
            {
                errors.Add($"the bearer-key file could not be removed: {ex.Message}");
            }
        }
    }
    finally
    {
        CryptographicOperations.ZeroMemory(externalKeyOne);
        CryptographicOperations.ZeroMemory(externalKeyTwo);
        Array.Clear(password);
        Array.Clear(wrongPassword);
        Environment.CurrentDirectory = originalWorkingDirectory;
    }

    if (errors.Count != 0) throw new Exception(string.Join(" | ", errors));
    Log("PASS  unconditional cleanup");
}

void ReportFailure(Exception ex)
{
    Log($"ERROR {ex.GetType().Name}: {ex.Message}");
    if (ex is VaultOperationException vaultError && !string.IsNullOrWhiteSpace(vaultError.Detail))
        Log($"      detail: {vaultError.Detail}");
}

var passed = await SmokeLifecycle.RunAsync(RunSmokeBodyAsync, CleanupSmokeAsync, ReportFailure);
Log(passed ? "RESULT: ALL PASS" : "RESULT: FAILED");
Environment.ExitCode = passed ? 0 : 1;
