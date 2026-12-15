using System.Runtime.InteropServices;
using System.Security;
using System.Security.Cryptography;
using System.Text;
using System.Text.Json;

namespace VaultDrop.Core.Engine;

public sealed class VaultEngine(IProcessRunner runner)
{
    private static string Encode(string script) =>
        Convert.ToBase64String(Encoding.Unicode.GetBytes(script));

    private Task<ProcessResult> RunPsAsync(string script, string? stdin = null, CancellationToken ct = default) =>
        runner.RunAsync("powershell.exe",
            $"-NoProfile -NonInteractive -ExecutionPolicy Bypass -EncodedCommand {Encode(script)}", stdin, ct);

    private Task<ProcessResult> RunPsBinaryAsync(string script, ReadOnlyMemory<byte> stdin,
        CancellationToken ct = default) =>
        runner.RunBinaryAsync("powershell.exe",
            $"-NoProfile -NonInteractive -ExecutionPolicy Bypass -EncodedCommand {Encode(script)}", stdin, ct);

    private static string ToPlaintext(SecureString s)
    {
        var ptr = Marshal.SecureStringToGlobalAllocUnicode(s);
        try { return Marshal.PtrToStringUni(ptr)!; }
        finally { Marshal.ZeroFreeGlobalAllocUnicode(ptr); }
    }

    private static byte[] CopyExternalKey(ReadOnlyMemory<byte> externalKey)
    {
        if (externalKey.Length != 32)
            throw new ArgumentException("The external device key must be exactly 32 bytes.",
                nameof(externalKey));
        return externalKey.ToArray();
    }

    private static byte[] CopyLegacyDevicePassword(ReadOnlyMemory<char> password)
    {
        if (password.Length != 64)
            throw new ArgumentException(
                "The legacy device password must be exactly 64 uppercase hexadecimal characters.",
                nameof(password));

        var ownedPassword = GC.AllocateUninitializedArray<byte>(64);
        try
        {
            var source = password.Span;
            for (var i = 0; i < source.Length; i++)
            {
                var c = source[i];
                if (c is not (>= '0' and <= '9') and not (>= 'A' and <= 'F'))
                    throw new ArgumentException(
                        "The legacy device password must be exactly 64 uppercase hexadecimal characters.",
                        nameof(password));
                ownedPassword[i] = (byte)c;
            }
            return ownedPassword;
        }
        catch
        {
            CryptographicOperations.ZeroMemory(ownedPassword);
            throw;
        }
    }

    private static JsonElement ParseJson(ProcessResult r, string operation)
    {
        if (!r.Ok) throw new VaultOperationException($"{operation} failed.", r.StdErr.Trim());
        try { return JsonDocument.Parse(r.StdOut).RootElement; }
        catch (JsonException)
        {
            throw new VaultOperationException($"{operation} returned unreadable output.", r.StdOut + r.StdErr);
        }
    }

    public async Task<VaultStatus> GetStatusAsync(string vhdPath,
        CancellationToken cancellationToken = default)
    {
        cancellationToken.ThrowIfCancellationRequested();
        if (!File.Exists(vhdPath)) return new VaultStatus(VaultState.NoVault, null, null);
        var json = ParseJson(await RunPsAsync(VaultScripts.Status(vhdPath),
            ct: cancellationToken), "Status check");
        var state = Enum.Parse<VaultState>(json.GetProperty("state").GetString()!);
        string? drive = json.TryGetProperty("drive", out var d) && d.ValueKind == JsonValueKind.String ? d.GetString() : null;
        long? free = json.TryGetProperty("freeBytes", out var f) && f.ValueKind == JsonValueKind.Number ? f.GetInt64() : null;
        return new VaultStatus(state, drive, free);
    }

    /// <summary>
    /// Attaches the vault and returns the mount point to unlock against. The
    /// volume is deliberately left without a drive letter until it is unlocked,
    /// so Windows never raises its own BitLocker prompt alongside ours. Call
    /// <see cref="AssignDriveLetterAsync"/> once unlocked.
    /// </summary>
    public async Task<string> MountAsync(string vhdPath,
        CancellationToken cancellationToken = default)
    {
        var json = ParseJson(await RunPsAsync(VaultScripts.Mount(vhdPath),
            ct: cancellationToken), "Mount");
        // A vault that already has a letter (previously unlocked) can keep it.
        var drive = json.TryGetProperty("drive", out var d) ? d.GetString() : null;
        return string.IsNullOrEmpty(drive) ? json.GetProperty("mountPoint").GetString()! : drive;
    }

    /// <summary>Gives the unlocked vault a drive letter and returns it.</summary>
    public async Task<string> AssignDriveLetterAsync(string vhdPath,
        CancellationToken cancellationToken = default)
    {
        var json = ParseJson(await RunPsAsync(VaultScripts.AssignDriveLetter(vhdPath),
            ct: cancellationToken), "Assign drive letter");
        return json.GetProperty("drive").GetString()!;
    }

    public async Task UnlockAsync(string mountPoint, SecureString password,
        CancellationToken cancellationToken = default)
    {
        var r = await RunPsAsync(VaultScripts.UnlockWithTextPassword(mountPoint),
            stdin: ToPlaintext(password), ct: cancellationToken);
        if (r.Ok) return;
        // Only Unlock can produce a wrong-password failure; other operations name
        // password-ish parameters in unrelated errors and must not be misread as one.
        throw r.StdErr.Contains("password", StringComparison.OrdinalIgnoreCase)
            ? new WrongPasswordException()
            : new VaultOperationException("Unlock failed.", r.StdErr.Trim());
    }

    public async Task UnlockAsync(string mountPoint, ReadOnlyMemory<char> password,
        CancellationToken cancellationToken = default)
    {
        var ownedPassword = CopyLegacyDevicePassword(password);
        try
        {
            var r = await RunPsBinaryAsync(
                VaultScripts.Unlock(mountPoint), ownedPassword, cancellationToken);
            if (r.Ok) return;
            throw r.StdErr.Contains("password", StringComparison.OrdinalIgnoreCase)
                ? new WrongPasswordException()
                : new VaultOperationException("Unlock failed.", r.StdErr.Trim());
        }
        finally
        {
            CryptographicOperations.ZeroMemory(ownedPassword);
        }
    }

    public async Task UnlockWithRecoveryAsync(string mountPoint, string recoveryPassword,
        CancellationToken cancellationToken = default)
    {
        var r = await RunPsAsync(VaultScripts.UnlockWithRecovery(mountPoint), stdin: recoveryPassword,
            ct: cancellationToken);
        if (!r.Ok)
            throw new VaultOperationException("The recovery key did not unlock the vault.", r.StdErr.Trim());
    }

    public async Task<string> AddPasswordProtectorAsync(string mountPoint, SecureString password,
        CancellationToken cancellationToken = default)
    {
        var json = ParseJson(await RunPsAsync(
            VaultScripts.AddPasswordProtectorWithTextPassword(mountPoint),
            stdin: ToPlaintext(password), ct: cancellationToken), "Adding this device");
        return json.GetProperty("deviceProtectorId").GetString()!;
    }

    public async Task<string> AddPasswordProtectorAsync(string mountPoint,
        ReadOnlyMemory<char> password, CancellationToken cancellationToken = default)
    {
        var ownedPassword = CopyLegacyDevicePassword(password);
        try
        {
            var json = ParseJson(await RunPsBinaryAsync(
                VaultScripts.AddPasswordProtector(mountPoint), ownedPassword, cancellationToken),
                "Adding this device");
            return json.GetProperty("deviceProtectorId").GetString()!;
        }
        finally
        {
            CryptographicOperations.ZeroMemory(ownedPassword);
        }
    }

    public async Task<string> AddExternalKeyProtectorAsync(string mountPoint,
        ReadOnlyMemory<byte> externalKey, CancellationToken cancellationToken = default)
    {
        var ownedKey = CopyExternalKey(externalKey);
        try
        {
            var json = ParseJson(await RunPsBinaryAsync(
                VaultScripts.AddExternalKeyProtector(mountPoint), ownedKey, cancellationToken),
                "Adding this device");
            var protectorId = json.TryGetProperty("deviceProtectorId", out var id)
                ? id.GetString()
                : null;
            if (protectorId is null || !Guid.TryParseExact(protectorId, "B", out _))
                throw new VaultOperationException(
                    "BitLocker did not return a valid device protector ID.",
                    json.GetRawText());
            return protectorId;
        }
        finally
        {
            CryptographicOperations.ZeroMemory(ownedKey);
        }
    }

    public async Task<string> UnlockWithExternalKeyAsync(string mountPoint,
        ReadOnlyMemory<byte> externalKey, CancellationToken cancellationToken = default)
    {
        var ownedKey = CopyExternalKey(externalKey);
        try
        {
            var json = ParseJson(await RunPsBinaryAsync(
                VaultScripts.UnlockWithExternalKey(mountPoint), ownedKey, cancellationToken),
                "Device-key unlock");

            if (!json.TryGetProperty("returnValue", out var value)
                || value.ValueKind != JsonValueKind.Number
                || !value.TryGetUInt32(out var returnValue))
                throw new VaultOperationException(
                    "Device-key unlock returned unreadable output.", json.GetRawText());
            if (returnValue != 0)
                throw new BitLockerWmiResultException(returnValue);
            if (!json.TryGetProperty("ok", out var ok)
                || ok.ValueKind is not (JsonValueKind.True or JsonValueKind.False)
                || !ok.GetBoolean())
                throw new VaultOperationException(
                    "BitLocker did not confirm that the vault was unlocked.", json.GetRawText());
            var protectorId = json.TryGetProperty("deviceProtectorId", out var id)
                ? id.GetString()
                : null;
            if (protectorId is null || !Guid.TryParseExact(protectorId, "B", out _))
                throw new VaultOperationException(
                    "BitLocker did not identify the external device protector that unlocked the vault.",
                    json.GetRawText());
            return protectorId;
        }
        finally
        {
            CryptographicOperations.ZeroMemory(ownedKey);
        }
    }

    public async Task<ProvisioningProtectorMetadata> GetProvisioningProtectorsAsync(
        string mountPoint, CancellationToken cancellationToken = default)
    {
        var json = ParseJson(await RunPsAsync(VaultScripts.GetProvisioningProtectors(mountPoint),
            ct: cancellationToken), "Reading the interrupted vault protectors");
        var deviceProtectorId = json.GetProperty("deviceProtectorId").GetString();
        if (deviceProtectorId is null || !Guid.TryParseExact(deviceProtectorId, "B", out _))
            throw new VaultOperationException(
                "VaultDrop could not identify the interrupted vault's device protector.",
                json.GetRawText());
        var recoveryPassword = json.TryGetProperty("recoveryPassword", out var recovery)
                               && recovery.ValueKind == JsonValueKind.String
            ? recovery.GetString()
            : null;
        var recoveryProtectorId = json.TryGetProperty("recoveryProtectorId", out var protector)
                                  && protector.ValueKind == JsonValueKind.String
            ? protector.GetString()
            : null;
        if ((recoveryPassword is null) != (recoveryProtectorId is null)
            || (recoveryProtectorId is not null
                && !Guid.TryParseExact(recoveryProtectorId, "B", out _)))
            throw new VaultOperationException(
                "BitLocker returned inconsistent recovery protector details.",
                json.GetRawText());
        return new ProvisioningProtectorMetadata(
            deviceProtectorId, recoveryPassword, recoveryProtectorId);
    }

    public async Task<RecoveryProtectorMetadata> AddRecoveryProtectorAsync(string mountPoint,
        CancellationToken cancellationToken = default)
    {
        var json = ParseJson(await RunPsAsync(VaultScripts.AddRecoveryProtector(mountPoint),
            ct: cancellationToken), "Adding a replacement recovery key");
        var recovery = json.GetProperty("recoveryPassword").GetString();
        var protectorId = json.GetProperty("recoveryProtectorId").GetString();
        if (string.IsNullOrWhiteSpace(recovery)
            || protectorId is null || !Guid.TryParseExact(protectorId, "B", out _))
            throw new VaultOperationException(
                "BitLocker did not return a valid replacement recovery key.",
                json.GetRawText());
        return new RecoveryProtectorMetadata(recovery, protectorId);
    }

    public async Task<IReadOnlyList<BitLockerKeyProtector>> GetKeyProtectorsAsync(
        string mountPoint, CancellationToken cancellationToken = default)
    {
        var json = ParseJson(await RunPsAsync(VaultScripts.GetKeyProtectors(mountPoint),
            ct: cancellationToken), "Reading BitLocker protectors");
        if (json.ValueKind != JsonValueKind.Array)
            throw new VaultOperationException("Reading BitLocker protectors returned unreadable output.",
                json.GetRawText());

        var result = new List<BitLockerKeyProtector>();
        foreach (var item in json.EnumerateArray())
        {
            var id = item.TryGetProperty("id", out var idValue) ? idValue.GetString() : null;
            var type = item.TryGetProperty("type", out var typeValue) ? typeValue.GetString() : null;
            if (id is null || !Guid.TryParseExact(id, "B", out _) || string.IsNullOrWhiteSpace(type))
                throw new VaultOperationException("Reading BitLocker protectors returned unreadable output.",
                    item.GetRawText());
            result.Add(new BitLockerKeyProtector(id, type));
        }
        return result;
    }

    public async Task RemoveKeyProtectorAsync(string mountPoint, string protectorId,
        CancellationToken cancellationToken = default)
    {
        var result = await RunPsAsync(VaultScripts.RemoveKeyProtector(mountPoint, protectorId),
            ct: cancellationToken);
        if (!result.Ok)
            throw new VaultOperationException("Retiring the previous device protector failed.",
                result.StdErr.Trim());
    }

    public async Task LockAsync(string mountPoint, string vhdPath,
        CancellationToken cancellationToken = default)
    {
        var r = await RunPsAsync(VaultScripts.Lock(mountPoint, vhdPath),
            ct: cancellationToken);
        if (!r.Ok) throw new VaultOperationException("Lock failed.", r.StdErr.Trim());
    }

    /// <summary>
    /// Detaches the image without touching BitLocker. For cleanup paths where
    /// no drive letter is known, or the volume may not be encrypted yet.
    /// </summary>
    public async Task DetachAsync(string vhdPath,
        CancellationToken cancellationToken = default)
    {
        var r = await RunPsAsync(VaultScripts.Detach(vhdPath), ct: cancellationToken);
        if (!r.Ok) throw new VaultOperationException("Detach failed.", r.StdErr.Trim());
    }

    public async Task<string> CreateVaultAsync(string vhdPath, int sizeMb, SecureString password,
        IProgress<string>? progress = null, CancellationToken cancellationToken = default) =>
        (await CreateVaultWithMetadataAsync(vhdPath, sizeMb, password, progress,
            cancellationToken)).RecoveryPassword;

    public async Task<string> CreateVaultAsync(string vhdPath, int sizeMb,
        ReadOnlyMemory<char> password, IProgress<string>? progress = null,
        CancellationToken cancellationToken = default) =>
        (await CreateVaultWithMetadataAsync(vhdPath, sizeMb, password, progress,
            cancellationToken)).RecoveryPassword;

    public async Task<VaultCreationMetadata> CreateVaultWithMetadataAsync(string vhdPath, int sizeMb,
        SecureString password, IProgress<string>? progress = null,
        CancellationToken cancellationToken = default) =>
        await CreateVaultWithMetadataCoreAsync(vhdPath, sizeMb,
            (drive, ct) => RunPsAsync(VaultScripts.EnableBitLockerWithTextPassword(drive),
                stdin: ToPlaintext(password), ct: ct), progress, cancellationToken);

    public async Task<VaultCreationMetadata> CreateVaultWithMetadataAsync(string vhdPath, int sizeMb,
        ReadOnlyMemory<char> password, IProgress<string>? progress = null,
        CancellationToken cancellationToken = default)
    {
        var ownedPassword = CopyLegacyDevicePassword(password);
        try
        {
            return await CreateVaultWithMetadataCoreAsync(vhdPath, sizeMb,
                (drive, ct) => RunPsBinaryAsync(
                    VaultScripts.EnableBitLocker(drive), ownedPassword, ct),
                progress, cancellationToken);
        }
        finally
        {
            CryptographicOperations.ZeroMemory(ownedPassword);
        }
    }

    private async Task<VaultCreationMetadata> CreateVaultWithMetadataCoreAsync(
        string vhdPath, int sizeMb,
        Func<string, CancellationToken, Task<ProcessResult>> enableBitLocker,
        IProgress<string>? progress, CancellationToken cancellationToken)
    {
        cancellationToken.ThrowIfCancellationRequested();
        Directory.CreateDirectory(Path.GetDirectoryName(vhdPath)!);
        if (File.Exists(vhdPath))
            throw new VaultOperationException("A vault already exists at this location.", vhdPath);

        var diskpartSucceeded = false;
        CreatedVaultFileLease? createdFile = null;
        try
        {
            progress?.Report("Creating the vault file");
            var dp = await runner.RunAsync("diskpart.exe", "",
                stdin: VaultScripts.DiskpartCreate(vhdPath, sizeMb), ct: cancellationToken);
            if (!dp.Ok) throw new VaultOperationException("Creating the vault file failed.", dp.StdOut + dp.StdErr);
            diskpartSucceeded = true;
            createdFile = CreatedVaultFileLease.Capture(vhdPath);

            progress?.Report("Formatting the vault");
            var fmt = ParseJson(await RunPsAsync(VaultScripts.InitAndFormat(vhdPath),
                ct: cancellationToken), "Format");
            var drive = fmt.GetProperty("drive").GetString()!;

            progress?.Report("Encrypting with BitLocker");
            var bl = ParseJson(await enableBitLocker(drive, cancellationToken), "Encryption");
            var recovery = bl.GetProperty("recoveryPassword").GetString()!;
            var deviceProtectorId = bl.TryGetProperty("deviceProtectorId", out var protector)
                ? protector.GetString() : null;

            progress?.Report("Locking the vault");
            await LockAsync(drive, vhdPath, cancellationToken);
            return new VaultCreationMetadata(recovery, deviceProtectorId);
        }
        catch
        {
            // A failed DiskPart call gives us no trustworthy ownership of a
            // file that may have appeared at this path concurrently. Never
            // detach or delete that ambiguous object.
            if (!diskpartSucceeded || createdFile is null) throw;
            // Detach the partial disk, then delete only the file identity that
            // DiskPart created. A later object at the same name is never removed.
            using var cleanup = new CancellationTokenSource(TimeSpan.FromSeconds(10));
            try { await DetachAsync(vhdPath, cleanup.Token); } catch { }
            for (var attempt = 1; attempt <= 5; attempt++)
            {
                try { if (createdFile.DeleteCapturedFile()) break; }
                catch (IOException)
                {
                    try { await Task.Delay(500, cleanup.Token); }
                    catch (OperationCanceledException) { break; }
                }
            }
            throw;
        }
        finally { createdFile?.Dispose(); }
    }
}

public sealed record VaultCreationMetadata(string RecoveryPassword, string? DeviceProtectorId);
public sealed record BitLockerKeyProtector(string Id, string Type);
public sealed record ProvisioningProtectorMetadata(
    string DeviceProtectorId, string? RecoveryPassword, string? RecoveryProtectorId);
public sealed record RecoveryProtectorMetadata(string RecoveryPassword, string ProtectorId);
