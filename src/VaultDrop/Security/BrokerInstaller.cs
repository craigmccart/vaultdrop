using System.ComponentModel;
using System.Diagnostics;
using System.IO;
using System.Reflection;
using System.Security.AccessControl;
using System.Security.Cryptography;
using System.Security.Principal;
using System.Text;
using System.Windows;
using VaultDrop.Core.Broker;

namespace VaultDrop.Security;

public interface IBrokerInstaller
{
    Task InstallAsync(Window owner, string vhdPath, byte[] helloPublicKey,
        CancellationToken cancellationToken = default);
}

public sealed class BrokerInstaller : IBrokerInstaller
{
    private const string SetupResourceName = "VaultDrop.Payload.VaultDrop.Setup.exe";
    private const string SetupHashMetadataKey = "VaultDrop.EmbeddedSetup.SHA256";

    public async Task InstallAsync(Window owner, string vhdPath, byte[] helloPublicKey,
        CancellationToken cancellationToken = default)
    {
        _ = owner; // retained so UI implementations can own future setup surfaces
        var ownerSid = WindowsIdentity.GetCurrent().User?.Value
            ?? throw new InvalidOperationException("VaultDrop could not identify the current Windows account.");
        var validatedVhdPath = VaultPathPolicy.Validate(vhdPath);
        var localApplicationData = Environment.GetFolderPath(Environment.SpecialFolder.LocalApplicationData);
        if (string.IsNullOrWhiteSpace(localApplicationData)
            || !Path.IsPathFullyQualified(localApplicationData))
            throw new InvalidOperationException("Windows did not provide the current account's local data directory.");
        var stagingRoot = Path.Combine(localApplicationData, "VaultDrop", "SetupStaging");
        SecureInstallPath.EnsureNoReparsePoints(stagingRoot);
        Directory.CreateDirectory(stagingRoot);
        SecureInstallPath.EnsureNoReparsePoints(stagingRoot);
        using var stagingRootLock = SecureInstallPath.LockDirectory(stagingRoot);

        var stagingDirectory = Path.Combine(stagingRoot,
            "setup-" + RandomNumberGenerator.GetHexString(24));
        CreatePrivateStagingDirectory(stagingDirectory, new SecurityIdentifier(ownerSid));
        var setupPath = Path.Combine(stagingDirectory, "VaultDrop.Setup.exe");

        try
        {
            await RunSetupAsync(setupPath, stagingDirectory, ownerSid, validatedVhdPath,
                helloPublicKey, cancellationToken);
        }
        finally
        {
            try
            {
                SecureInstallPath.EnsureNoReparsePoints(stagingDirectory);
                SecureInstallPath.EnsureNoReparsePoints(setupPath);
                if (File.Exists(setupPath)) File.Delete(setupPath);
                if (Directory.Exists(stagingDirectory)) Directory.Delete(stagingDirectory, recursive: false);
            }
            catch (IOException) { /* A cancelled elevated process may still have its image mapped. */ }
            catch (UnauthorizedAccessException) { /* Leave a locked, hash-verified payload rather than weaken ACLs. */ }
        }

        // 30 seconds, not 5: a freshly installed single-file service gets its
        // first-execution Defender scan and JIT on this exact start, and that
        // routinely outlives a short window on consumer machines. This failed
        // in the field with the broker perfectly healthy two seconds later.
        var broker = new BrokerClient();
        Exception? last = null;
        for (var attempt = 0; attempt < 40; attempt++)
        {
            cancellationToken.ThrowIfCancellationRequested();
            try
            {
                if (!ProductBuild.Matches(await broker.ReadBuildAsync(cancellationToken)))
                    throw new InvalidOperationException("The installed service needs the current VaultDrop installer.");
                return;
            }
            catch (BrokerClientException ex) { last = ex; await Task.Delay(750, cancellationToken); }
        }
        throw new InvalidOperationException(
            "The unlock service installed but has not answered yet. It is usually just " +
            "slow to start the first time — try Create vault again in a few seconds.", last);
    }

    private static async Task RunSetupAsync(string setupPath, string stagingDirectory, string ownerSid,
        string vhdPath, byte[] helloPublicKey, CancellationToken cancellationToken)
    {
        var assembly = typeof(BrokerInstaller).Assembly;
        var expectedHash = assembly.GetCustomAttributes<AssemblyMetadataAttribute>()
            .SingleOrDefault(attribute => string.Equals(attribute.Key, SetupHashMetadataKey,
                StringComparison.Ordinal))?.Value;
        if (string.IsNullOrWhiteSpace(expectedHash))
            throw new InvalidOperationException("This VaultDrop build is missing its Setup integrity manifest.");
        using var resource = assembly.GetManifestResourceStream(SetupResourceName)
            ?? throw new InvalidOperationException("This VaultDrop build is missing its embedded Setup component.");
        using var directoryLock = SecureInstallPath.LockDirectory(stagingDirectory);
        EmbeddedPayload.ExtractVerified(resource, setupPath, expectedHash);
        using var setupLock = new FileStream(setupPath, FileMode.Open, FileAccess.Read, FileShare.Read);
        EmbeddedPayload.Verify(setupLock, expectedHash);

        var start = CreateSetupStartInfo(setupPath, expectedHash, ownerSid, vhdPath, helloPublicKey);

        try
        {
            using var process = Process.Start(start)
                ?? throw new InvalidOperationException("VaultDrop setup did not start.");
            await process.WaitForExitAsync(cancellationToken);
            if (process.ExitCode != 0)
                throw new InvalidOperationException("The unlock service was not installed.");
        }
        catch (Win32Exception ex) when (ex.NativeErrorCode == 1223)
        {
            throw new InvalidOperationException("Administrator approval was cancelled. Setup made no vault.", ex);
        }
        catch (Win32Exception ex)
        {
            throw new InvalidOperationException(FormatSetupLaunchFailure(ex), ex);
        }
    }

    internal static string FormatSetupLaunchFailure(Win32Exception exception)
    {
        ArgumentNullException.ThrowIfNull(exception);
        return "Windows could not start VaultDrop's verified setup component " +
               $"(Windows error {exception.NativeErrorCode}: {exception.Message}). " +
               "Setup made no vault.";
    }

    internal static ProcessStartInfo CreateSetupStartInfo(
        string setupPath,
        string expectedHash,
        string ownerSid,
        string vhdPath,
        byte[] helloPublicKey)
    {
        if (!Path.IsPathFullyQualified(setupPath))
            throw new ArgumentException("VaultDrop Setup must have a fully qualified path.", nameof(setupPath));
        if (expectedHash.Length != 64 || !expectedHash.All(Uri.IsHexDigit))
            throw new ArgumentException("VaultDrop Setup must have a SHA-256 integrity value.", nameof(expectedHash));

        var systemDirectory = Environment.GetFolderPath(Environment.SpecialFolder.System);
        if (string.IsNullOrWhiteSpace(systemDirectory) || !Path.IsPathFullyQualified(systemDirectory))
            throw new InvalidOperationException("Windows did not provide its trusted system directory.");
        var powerShellPath = Path.Combine(
            systemDirectory, "WindowsPowerShell", "v1.0", "powershell.exe");
        var setupArguments = BuildSetupArguments(ownerSid, vhdPath, helloPublicKey);
        var launcherScript = CreateVerifiedSetupLauncherScript(
            setupPath, expectedHash, setupArguments);
        var encodedCommand = Convert.ToBase64String(Encoding.Unicode.GetBytes(launcherScript));

        var start = new ProcessStartInfo(powerShellPath)
        {
            UseShellExecute = true,
            Verb = "runas",
            WindowStyle = ProcessWindowStyle.Hidden,
            WorkingDirectory = systemDirectory,
        };
        start.ArgumentList.Add("-NoLogo");
        start.ArgumentList.Add("-NoProfile");
        start.ArgumentList.Add("-NonInteractive");
        start.ArgumentList.Add("-WindowStyle");
        start.ArgumentList.Add("Hidden");
        start.ArgumentList.Add("-EncodedCommand");
        start.ArgumentList.Add(encodedCommand);
        return start;
    }

    private static string CreateVerifiedSetupLauncherScript(
        string setupPath,
        string expectedHash,
        string setupArguments)
    {
        var encodedSetupPath = EncodeUtf8(setupPath);
        var encodedExpectedHash = EncodeUtf8(expectedHash);
        var encodedSetupArguments = EncodeUtf8(setupArguments);

        // Dynamic values remain data after elevation. The elevated process
        // re-opens the payload through the parent's read-only sharing lock and
        // verifies it again before CreateProcess receives the exact path.
        return string.Join("\n",
            "$ErrorActionPreference='Stop'",
            "function Decode([string]$value) { [Text.Encoding]::UTF8.GetString([Convert]::FromBase64String($value)) }",
            "try {",
            $"$setup=Decode('{encodedSetupPath}')",
            $"$expected=Decode('{encodedExpectedHash}')",
            $"$arguments=Decode('{encodedSetupArguments}')",
            "$stream=[IO.File]::Open($setup,[IO.FileMode]::Open,[IO.FileAccess]::Read,[IO.FileShare]::Read)",
            "$sha=[Security.Cryptography.SHA256]::Create()",
            "try { $actual=-join ($sha.ComputeHash($stream) | ForEach-Object { $_.ToString('x2') }) } finally { $sha.Dispose(); $stream.Dispose() }",
            "if (-not [String]::Equals($actual,$expected,[StringComparison]::OrdinalIgnoreCase)) { throw 'VaultDrop Setup failed its elevated integrity check.' }",
            "$psi=New-Object Diagnostics.ProcessStartInfo",
            "$psi.FileName=$setup",
            "$psi.Arguments=$arguments",
            "$psi.UseShellExecute=$false",
            "$psi.CreateNoWindow=$true",
            "$psi.WindowStyle=[Diagnostics.ProcessWindowStyle]::Hidden",
            "$psi.WorkingDirectory=[IO.Path]::GetDirectoryName($setup)",
            "$child=[Diagnostics.Process]::Start($psi)",
            "if ($null -eq $child) { throw 'VaultDrop Setup did not start.' }",
            "try { $child.WaitForExit(); $exitCode=$child.ExitCode } finally { $child.Dispose() }",
            "exit $exitCode",
            "} catch { [Console]::Error.WriteLine($_.Exception.Message); exit 1 }");
    }

    private static string EncodeUtf8(string value) =>
        Convert.ToBase64String(Encoding.UTF8.GetBytes(value));

    private static string BuildSetupArguments(string ownerSid, string vhdPath, byte[] helloPublicKey) =>
        string.Join(' ',
            QuoteWindowsArgument("install"),
            QuoteWindowsArgument("--owner-sid"),
            QuoteWindowsArgument(ownerSid),
            QuoteWindowsArgument("--vhd-path"),
            QuoteWindowsArgument(vhdPath),
            QuoteWindowsArgument("--public-key"),
            QuoteWindowsArgument(Convert.ToBase64String(helloPublicKey)));

    private static string QuoteWindowsArgument(string value)
    {
        ArgumentNullException.ThrowIfNull(value);
        if (value.Length > 0 && !value.Any(char.IsWhiteSpace) && !value.Contains('"'))
            return value;

        var result = new StringBuilder(value.Length + 2).Append('"');
        var backslashes = 0;
        foreach (var character in value)
        {
            if (character == '\\')
            {
                backslashes++;
                continue;
            }

            if (character == '"')
            {
                result.Append('\\', backslashes * 2 + 1).Append('"');
                backslashes = 0;
                continue;
            }

            result.Append('\\', backslashes).Append(character);
            backslashes = 0;
        }

        return result.Append('\\', backslashes * 2).Append('"').ToString();
    }

    private static void CreatePrivateStagingDirectory(string path, SecurityIdentifier owner)
    {
        var security = new DirectorySecurity();
        security.SetOwner(owner);
        security.SetAccessRuleProtection(isProtected: true, preserveInheritance: false);
        security.AddAccessRule(new FileSystemAccessRule(owner, FileSystemRights.FullControl,
            InheritanceFlags.ContainerInherit | InheritanceFlags.ObjectInherit,
            PropagationFlags.None, AccessControlType.Allow));
        security.AddAccessRule(new FileSystemAccessRule(
            new SecurityIdentifier(WellKnownSidType.LocalSystemSid, null), FileSystemRights.FullControl,
            InheritanceFlags.ContainerInherit | InheritanceFlags.ObjectInherit,
            PropagationFlags.None, AccessControlType.Allow));
        security.AddAccessRule(new FileSystemAccessRule(
            new SecurityIdentifier(WellKnownSidType.BuiltinAdministratorsSid, null),
            FileSystemRights.ReadAndExecute,
            InheritanceFlags.ContainerInherit | InheritanceFlags.ObjectInherit,
            PropagationFlags.None, AccessControlType.Allow));
        new DirectoryInfo(path).Create(security);
        SecureInstallPath.EnsureNoReparsePoints(path);
    }
}
