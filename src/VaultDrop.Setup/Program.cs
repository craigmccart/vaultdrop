using System.ComponentModel;
using System.Diagnostics;
using System.Reflection;
using System.Runtime.InteropServices;
using System.Security.AccessControl;
using System.Security.Principal;
using System.ServiceProcess;
using System.Text.Json;
using System.Text.Json.Serialization;
using Microsoft.Win32.SafeHandles;
using VaultDrop.Core.Broker;

namespace VaultDrop.Setup;

internal static partial class Program
{
    private const string BrokerResourceName = "VaultDrop.Setup.Payload.VaultDrop.Broker.exe";
    private const string BrokerHashMetadataKey = "VaultDrop.EmbeddedBroker.SHA256";
    private const int ErrorAlreadyExists = 183;
    private const uint TokenAdjustPrivileges = 0x0020;
    private const uint TokenQuery = 0x0008;
    private const uint SePrivilegeEnabled = 0x0002;

    private static readonly JsonSerializerOptions JsonOptions = new()
    {
        WriteIndented = true,
        UnmappedMemberHandling = JsonUnmappedMemberHandling.Disallow,
    };

    [STAThread]
    private static int Main(string[] args)
    {
        try
        {
            Application.SetHighDpiMode(HighDpiMode.PerMonitorV2);
            if (args.Length == 0 || args is ["uninstall"])
                return Maintain(args.Length != 0);
            if (!string.Equals(args[0], "install", StringComparison.OrdinalIgnoreCase))
                throw new ArgumentException("Setup was not given a supported command.");

            var values = ParseArguments(args.Skip(1).ToArray());
            var vhdPath = VaultPathPolicy.Validate(Required(values, "vhd-path"));
            var identity = VaultPathIdentity.Capture(vhdPath)
                ?? throw new InvalidOperationException(
                    "Windows could not bind the vault to its physical volume. Setup stopped before trusting a drive-letter-only path.");
            var settings = new BrokerSettings
            {
                Version = 1,
                OwnerSid = Required(values, "owner-sid"),
                VhdPath = vhdPath,
                VolumeGuidPath = identity.VolumeGuidPath,
                VolumeRelativePath = identity.RelativePath,
                HelloPublicKeyBase64 = Required(values, "public-key"),
            };
            Validate(settings);
            Install(settings);
            return 0;
        }
        catch (Exception ex)
        {
            System.Windows.Forms.MessageBox.Show(
                $"VaultDrop could not finish setup.\n\n{ex.Message}",
                "VaultDrop setup", MessageBoxButtons.OK, MessageBoxIcon.Error);
            return 1;
        }
    }

    private static void Install(BrokerSettings requested)
    {
        var assembly = typeof(Program).Assembly;
        var expectedBrokerHash = assembly.GetCustomAttributes<AssemblyMetadataAttribute>()
            .SingleOrDefault(attribute => string.Equals(attribute.Key, BrokerHashMetadataKey,
                StringComparison.Ordinal))?.Value;
        if (string.IsNullOrWhiteSpace(expectedBrokerHash))
            throw new InvalidOperationException("This Setup build is missing its Broker integrity manifest.");
        using (var resource = assembly.GetManifestResourceStream(BrokerResourceName)
               ?? throw new InvalidOperationException("This Setup build is missing its embedded Broker payload."))
            EmbeddedPayload.Verify(resource, expectedBrokerHash);

        var programFiles = Environment.GetFolderPath(Environment.SpecialFolder.ProgramFiles);
        var commonData = Environment.GetFolderPath(Environment.SpecialFolder.CommonApplicationData);
        if (string.IsNullOrWhiteSpace(programFiles) || string.IsNullOrWhiteSpace(commonData))
            throw new InvalidOperationException("Windows did not provide its protected application directories.");
        var programRoot = Path.Combine(programFiles, "VaultDrop");
        var programDirectory = Path.Combine(programRoot, "Broker");
        var dataDirectory = Path.Combine(commonData, "VaultDrop");
        var settingsPath = Path.Combine(dataDirectory, "broker.json");
        var installedExe = Path.Combine(programDirectory, "VaultDrop.Broker.exe");

        SecureInstallPath.EnsureNoReparsePoints(programFiles);
        SecureInstallPath.EnsureNoReparsePoints(commonData);
        using var restorePrivilege = PrivilegeScope.Enable("SeRestorePrivilege");
        EnsureSystemOwnedDirectory(programRoot);
        EnsureSystemOwnedDirectory(programDirectory);
        EnsureSystemOwnedDirectory(dataDirectory);
        using var programLock = SecureInstallPath.LockDirectory(programDirectory);
        using var dataLock = SecureInstallPath.LockDirectory(dataDirectory);

        using var exclusive = MaintenanceLock(dataDirectory);
        var installed = LoadBuild(dataDirectory);
        if (File.Exists(Path.Combine(dataDirectory, "maintenance.json")) || installed == null
            || installed.Number != ProductBuild.Number || installed.BrokerHash != expectedBrokerHash.ToUpperInvariant())
            throw new InvalidOperationException("Run the matching VaultDrop installer before setting up a vault.");
        ValidatePrivilegedFile(installedExe);
        if (InstallTransaction.Hash(installedExe) != installed.BrokerHash)
            throw new InvalidOperationException("Run the VaultDrop installer to repair the unlock service.");
        bool serviceExists = CheckService(installedExe);
        if (serviceExists && !File.Exists(settingsPath))
            throw new InvalidOperationException("The existing service has no settings. Setup stopped to protect your vault.");

        if (File.Exists(settingsPath))
        {
            var existing = ReadSettings(settingsPath);
            var samePath = string.Equals(Path.GetFullPath(existing.VhdPath), Path.GetFullPath(requested.VhdPath),
                StringComparison.OrdinalIgnoreCase);
            var sameVolumeIdentity = existing.VolumeGuidPath is not null
                && requested.VolumeGuidPath is not null
                && string.Equals(existing.VolumeGuidPath, requested.VolumeGuidPath, StringComparison.OrdinalIgnoreCase)
                && string.Equals(existing.VolumeRelativePath, requested.VolumeRelativePath,
                    StringComparison.OrdinalIgnoreCase);
            var sameOwnerAndVault = string.Equals(existing.OwnerSid, requested.OwnerSid, StringComparison.Ordinal)
                && (sameVolumeIdentity || (existing.VolumeGuidPath is null && samePath));
            if (!sameOwnerAndVault)
                throw new InvalidOperationException(
                    "A different VaultDrop owner or vault is already enrolled. Existing security data was left untouched.");
            if (existing.WrappedSecretBase64 is not null
                && !string.Equals(existing.HelloPublicKeyBase64, requested.HelloPublicKeyBase64, StringComparison.Ordinal))
                throw new InvalidOperationException(
                    "This vault already has a different Windows Hello key. Use the recovery-key re-enrolment route.");
            if (existing.WrappedSecretBase64 != null || existing.Provisioning
                || existing.PendingRecoveryBase64 != null || existing.PendingReenrolSecretBase64 != null)
                throw new InvalidOperationException("This PC is already enrolled. Use Recovery or repair the installation.");
            if (serviceExists) StopService();
            requested = existing with
            {
                VhdPath = requested.VhdPath,
                VolumeGuidPath = requested.VolumeGuidPath,
                VolumeRelativePath = requested.VolumeRelativePath,
                HelloPublicKeyBase64 = requested.HelloPublicKeyBase64,
            };
        }

        // Only an empty, unprovisioned enrolment can be initialised here.
        // This command can never replace the installed service executable.
        WriteSettings(settingsPath, requested);
        try { StartBroker(installedExe, serviceExists); }
        catch
        {
            if (!serviceExists && CheckService(installedExe))
            {
                StopService();
                RunSc("delete", BrokerEndpoint.ServiceName);
            }
            throw;
        }
    }

    private static void StartBroker(string installedExe, bool serviceExists)
    {
        if (!serviceExists)
        {
            RunSc("create", BrokerEndpoint.ServiceName,
                "binPath=", Quote(installedExe), "start=", "auto",
                "obj=", "LocalSystem", "DisplayName=", "VaultDrop Unlock Broker");
            RunSc("description", BrokerEndpoint.ServiceName,
                "Unlocks the local VaultDrop BitLocker vault after Windows Hello approval.");
        }
        RunSc("failure", BrokerEndpoint.ServiceName,
            "reset=", "86400", "actions=", "restart/5000/restart/15000/none/0");
        RunSc("failureflag", BrokerEndpoint.ServiceName, "1");
        RunSc("start", BrokerEndpoint.ServiceName);
        WaitForService(ServiceControllerStatus.Running, TimeSpan.FromSeconds(20));
    }

    private static void Validate(BrokerSettings settings)
    {
        var sid = new SecurityIdentifier(settings.OwnerSid);
        if (sid.IsWellKnown(WellKnownSidType.LocalSystemSid)
            || sid.IsWellKnown(WellKnownSidType.BuiltinAdministratorsSid))
            throw new ArgumentException("Setup requires an individual Windows user SID.");
        _ = VaultPathPolicy.Validate(settings.VhdPath);
        var hasVolumeGuid = settings.VolumeGuidPath is not null;
        var hasRelativePath = settings.VolumeRelativePath is not null;
        if (hasVolumeGuid != hasRelativePath
            || (hasVolumeGuid && !VaultPathIdentity.IsValid(
                settings.VolumeGuidPath, settings.VolumeRelativePath)))
            throw new ArgumentException("The vault volume identity is invalid.");
        byte[] key;
        try { key = Convert.FromBase64String(settings.HelloPublicKeyBase64); }
        catch (FormatException) { throw new ArgumentException("The Windows Hello public key is invalid."); }
        try
        {
            if (!HelloSignatureVerifier.IsSupportedKey(key))
                throw new ArgumentException("The Windows Hello public key is not a supported 2048-bit RSA key.");
        }
        finally { System.Security.Cryptography.CryptographicOperations.ZeroMemory(key); }
    }

    private static BrokerSettings ReadSettings(string settingsPath)
    {
        SecureInstallPath.EnsureNoReparsePoints(settingsPath);
        ValidatePrivilegedFile(settingsPath);
        using var stream = new FileStream(settingsPath, FileMode.Open, FileAccess.Read, FileShare.Read);
        return JsonSerializer.Deserialize<BrokerSettings>(stream, JsonOptions)
            ?? throw new InvalidDataException("The existing broker settings are empty.");
    }

    private static void WriteSettings(string settingsPath, BrokerSettings settings)
    {
        SecureInstallPath.EnsureNoReparsePoints(settingsPath);
        var temporary = settingsPath + ".new-" +
                        System.Security.Cryptography.RandomNumberGenerator.GetHexString(16);
        try
        {
            using (var stream = new FileStream(temporary, FileMode.CreateNew, FileAccess.Write, FileShare.None,
                       bufferSize: 16384, FileOptions.WriteThrough))
            {
                JsonSerializer.Serialize(stream, settings, JsonOptions);
                stream.Flush(flushToDisk: true);
            }
            ProtectFile(temporary);
            File.Move(temporary, settingsPath, overwrite: true);
            ValidatePrivilegedFile(settingsPath);
        }
        finally
        {
            if (File.Exists(temporary)) File.Delete(temporary);
        }
    }

    private static void EnsureSystemOwnedDirectory(string directory)
    {
        SecureInstallPath.EnsureNoReparsePoints(directory);
        if (!Directory.Exists(directory))
        {
            if (File.Exists(directory))
                throw new UnauthorizedAccessException("A file blocks the protected VaultDrop directory.");
            var descriptor = IntPtr.Zero;
            try
            {
                if (!ConvertStringSecurityDescriptorToSecurityDescriptor(
                        PrivilegedDirectoryPolicy.SecurityDescriptor, 1, out descriptor, out _))
                    throw new Win32Exception(Marshal.GetLastWin32Error(),
                        "Could not prepare the protected VaultDrop directory permissions.");
                var attributes = new SecurityAttributes
                {
                    Length = Marshal.SizeOf<SecurityAttributes>(),
                    SecurityDescriptor = descriptor,
                    InheritHandle = false,
                };
                if (!CreateDirectory(directory, ref attributes))
                {
                    var error = Marshal.GetLastWin32Error();
                    if (error != ErrorAlreadyExists)
                        throw new Win32Exception(error, "Could not create the protected VaultDrop directory.");
                }
            }
            finally
            {
                if (descriptor != IntPtr.Zero) _ = LocalFree(descriptor);
            }
        }

        SecureInstallPath.EnsureNoReparsePoints(directory);
        var security = new DirectoryInfo(directory).GetAccessControl(
            AccessControlSections.Owner | AccessControlSections.Access);
        PrivilegedDirectoryPolicy.Validate(security.GetSecurityDescriptorSddlForm(
            AccessControlSections.Owner | AccessControlSections.Access));
    }

    private static void ProtectFile(string path)
    {
        SecureInstallPath.EnsureNoReparsePoints(path);
        var security = new FileSecurity();
        security.SetOwner(new SecurityIdentifier(WellKnownSidType.LocalSystemSid, null));
        security.SetAccessRuleProtection(isProtected: true, preserveInheritance: false);
        security.AddAccessRule(new FileSystemAccessRule(
            new SecurityIdentifier(WellKnownSidType.LocalSystemSid, null),
            FileSystemRights.FullControl, AccessControlType.Allow));
        security.AddAccessRule(new FileSystemAccessRule(
            new SecurityIdentifier(WellKnownSidType.BuiltinAdministratorsSid, null),
            FileSystemRights.FullControl, AccessControlType.Allow));
        new FileInfo(path).SetAccessControl(security);
        ValidatePrivilegedFile(path);
    }

    private static void ValidatePrivilegedFile(string path)
    {
        SecureInstallPath.EnsureNoReparsePoints(path);
        var security = new FileInfo(path).GetAccessControl(
            AccessControlSections.Owner | AccessControlSections.Access);
        PrivilegedDirectoryPolicy.ValidateFile(security.GetSecurityDescriptorSddlForm(
            AccessControlSections.Owner | AccessControlSections.Access));
    }

    private static void StopService()
    {
        using var service = new ServiceController(BrokerEndpoint.ServiceName);
        service.Refresh();
        if (service.Status == ServiceControllerStatus.Stopped) return;
        if (service.Status != ServiceControllerStatus.StopPending) service.Stop();
        service.WaitForStatus(ServiceControllerStatus.Stopped, TimeSpan.FromSeconds(20));
    }

    private static void WaitForService(ServiceControllerStatus status, TimeSpan timeout)
    {
        using var service = new ServiceController(BrokerEndpoint.ServiceName);
        service.WaitForStatus(status, timeout);
    }

    private static void RunSc(params string[] arguments)
    {
        var systemDirectory = Environment.SystemDirectory;
        if (string.IsNullOrWhiteSpace(systemDirectory) || !Path.IsPathFullyQualified(systemDirectory))
            throw new InvalidOperationException("Windows did not provide its protected System32 directory.");
        var scPath = Path.Combine(systemDirectory, "sc.exe");
        SecureInstallPath.EnsureNoReparsePoints(scPath);
        if (!File.Exists(scPath)) throw new FileNotFoundException("Windows Service Control is missing.", scPath);
        var start = new ProcessStartInfo(scPath)
        {
            UseShellExecute = false,
            CreateNoWindow = true,
            RedirectStandardOutput = true,
            RedirectStandardError = true,
            WorkingDirectory = systemDirectory,
        };
        foreach (var argument in arguments) start.ArgumentList.Add(argument);
        using var process = Process.Start(start) ?? throw new InvalidOperationException("Could not start Service Control.");
        var stdout = process.StandardOutput.ReadToEnd();
        var stderr = process.StandardError.ReadToEnd();
        process.WaitForExit();
        if (process.ExitCode != 0)
            throw new InvalidOperationException($"Service Control failed: {(stderr + stdout).Trim()}");
    }

    private static Dictionary<string, string> ParseArguments(string[] args)
    {
        if (args.Length % 2 != 0) throw new ArgumentException("Setup arguments are incomplete.");
        var values = new Dictionary<string, string>(StringComparer.OrdinalIgnoreCase);
        for (var i = 0; i < args.Length; i += 2)
        {
            if (!args[i].StartsWith("--", StringComparison.Ordinal) || args[i].Length < 3)
                throw new ArgumentException("Setup received an invalid option.");
            if (!values.TryAdd(args[i][2..], args[i + 1]))
                throw new ArgumentException("Setup received a duplicate option.");
        }
        return values;
    }

    private static string Required(Dictionary<string, string> values, string name) =>
        values.TryGetValue(name, out var value) && !string.IsNullOrWhiteSpace(value)
            ? value
            : throw new ArgumentException($"Setup is missing --{name}.");

    private static string Quote(string value) => $"\"{value}\"";

    [StructLayout(LayoutKind.Sequential)]
    private struct SecurityAttributes
    {
        public int Length;
        public IntPtr SecurityDescriptor;
        [MarshalAs(UnmanagedType.Bool)] public bool InheritHandle;
    }

    [StructLayout(LayoutKind.Sequential)]
    private struct Luid
    {
        public uint LowPart;
        public int HighPart;
    }

    [StructLayout(LayoutKind.Sequential)]
    private struct TokenPrivileges
    {
        public uint PrivilegeCount;
        public Luid Luid;
        public uint Attributes;
    }

    private sealed class PrivilegeScope(SafeAccessTokenHandle token, TokenPrivileges previous) : IDisposable
    {
        public static PrivilegeScope Enable(string privilege)
        {
            if (!OpenProcessToken(Process.GetCurrentProcess().Handle,
                    TokenAdjustPrivileges | TokenQuery, out var token))
                throw new Win32Exception(Marshal.GetLastWin32Error(),
                    "Could not open the elevated Setup token.");
            try
            {
                if (!LookupPrivilegeValue(null, privilege, out var luid))
                    throw new Win32Exception(Marshal.GetLastWin32Error(),
                        "Could not locate the required Windows privilege.");
                var requested = new TokenPrivileges
                {
                    PrivilegeCount = 1,
                    Luid = luid,
                    Attributes = SePrivilegeEnabled,
                };
                if (!AdjustTokenPrivileges(token, false, ref requested,
                        Marshal.SizeOf<TokenPrivileges>(), out var previous, out _))
                    throw new Win32Exception(Marshal.GetLastWin32Error(),
                        "Could not enable the required Windows privilege.");
                var error = Marshal.GetLastWin32Error();
                if (error != 0)
                    throw new Win32Exception(error,
                        "The elevated account does not hold the required Windows privilege.");
                return new PrivilegeScope(token, previous);
            }
            catch
            {
                token.Dispose();
                throw;
            }
        }

        public void Dispose()
        {
            try
            {
                var state = previous;
                if (!AdjustTokenPrivilegesWithoutPreviousState(token, false, ref state, 0,
                        IntPtr.Zero, IntPtr.Zero))
                    throw new Win32Exception(Marshal.GetLastWin32Error(),
                        "Could not restore the Setup process privileges.");
                var error = Marshal.GetLastWin32Error();
                if (error != 0)
                    throw new Win32Exception(error,
                        "Could not restore the Setup process privileges.");
            }
            finally
            {
                token.Dispose();
            }
        }
    }

    [DllImport("advapi32.dll", EntryPoint = "ConvertStringSecurityDescriptorToSecurityDescriptorW",
        CharSet = CharSet.Unicode, SetLastError = true)]
    [return: MarshalAs(UnmanagedType.Bool)]
    private static extern bool ConvertStringSecurityDescriptorToSecurityDescriptor(
        string stringSecurityDescriptor, uint stringSdRevision,
        out IntPtr securityDescriptor, out uint securityDescriptorSize);

    [DllImport("kernel32.dll", EntryPoint = "CreateDirectoryW", CharSet = CharSet.Unicode,
        SetLastError = true)]
    [return: MarshalAs(UnmanagedType.Bool)]
    private static extern bool CreateDirectory(string path, ref SecurityAttributes securityAttributes);

    [DllImport("kernel32.dll")]
    private static extern IntPtr LocalFree(IntPtr memory);

    [DllImport("advapi32.dll", SetLastError = true)]
    [return: MarshalAs(UnmanagedType.Bool)]
    private static extern bool OpenProcessToken(IntPtr processHandle, uint desiredAccess,
        out SafeAccessTokenHandle tokenHandle);

    [DllImport("advapi32.dll", EntryPoint = "LookupPrivilegeValueW", CharSet = CharSet.Unicode,
        SetLastError = true)]
    [return: MarshalAs(UnmanagedType.Bool)]
    private static extern bool LookupPrivilegeValue(string? systemName, string name, out Luid luid);

    [DllImport("advapi32.dll", SetLastError = true)]
    [return: MarshalAs(UnmanagedType.Bool)]
    private static extern bool AdjustTokenPrivileges(SafeAccessTokenHandle tokenHandle,
        [MarshalAs(UnmanagedType.Bool)] bool disableAllPrivileges,
        ref TokenPrivileges newState, int bufferLength,
        out TokenPrivileges previousState, out int returnLength);

    [DllImport("advapi32.dll", EntryPoint = "AdjustTokenPrivileges", SetLastError = true)]
    [return: MarshalAs(UnmanagedType.Bool)]
    private static extern bool AdjustTokenPrivilegesWithoutPreviousState(
        SafeAccessTokenHandle tokenHandle,
        [MarshalAs(UnmanagedType.Bool)] bool disableAllPrivileges,
        ref TokenPrivileges newState,
        int bufferLength,
        IntPtr previousState,
        IntPtr returnLength);
}
