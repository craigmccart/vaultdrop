using System.ComponentModel;
using System.Diagnostics;
using System.Reflection;
using System.Runtime.InteropServices;
using System.Security.AccessControl;
using System.Security.Principal;
using System.ServiceProcess;
using System.Text.Json;
using Microsoft.Win32;
using VaultDrop.Core.Broker;
using VaultDrop.Core.Engine;

namespace VaultDrop.Setup;

internal static partial class Program
{
    private const string Registration = @"SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall\VaultDrop";
    private const string DesktopAcl = "O:BAD:P(A;OICI;FA;;;SY)(A;OICI;FA;;;BA)(A;OICI;0x1200a9;;;BU)";

    private static FileStream MaintenanceLock(string data) =>
        new(Path.Combine(data, "maintenance.lock"), FileMode.OpenOrCreate, FileAccess.ReadWrite, FileShare.None);

    private static InstalledBuild? LoadBuild(string data)
    {
        var path = Path.Combine(data, "installed.json");
        SecureInstallPath.EnsureNoReparsePoints(path);
        return !File.Exists(path) ? null : JsonSerializer.Deserialize<InstalledBuild>(File.ReadAllBytes(path), JsonOptions)
            ?? throw new InvalidDataException("The installation record is unreadable.");
    }

    private static bool CheckService(string path, bool recovering = false)
    {
        using var key = Registry.LocalMachine.OpenSubKey(@"SYSTEM\CurrentControlSet\Services\" + BrokerEndpoint.ServiceName);
        if (key == null) return false;
        if (!string.Equals(key.GetValue("ImagePath") as string, Quote(path), StringComparison.OrdinalIgnoreCase)
            || !string.Equals(key.GetValue("ObjectName") as string, "LocalSystem", StringComparison.OrdinalIgnoreCase)
            || key.GetValue("Type") is not 16 || (!recovering && !File.Exists(path)))
            throw new InvalidOperationException("The registered service does not match VaultDrop. No replacement is allowed.");
        SecureInstallPath.EnsureNoReparsePoints(path);
        if (File.Exists(path) && !recovering) ValidatePrivilegedFile(path);
        return true;
    }

    private static void VerifyClosed(BrokerSettings settings, bool uninstall)
    {
        var platform = new VaultBrokerPlatform(() => VaultPathIdentity.Resolve(settings.VhdPath,
            settings.VolumeGuidPath, settings.VolumeRelativePath), new VaultEngine(new ProcessRunner()));
        var status = Task.Run(() => platform.GetStatusAsync()).GetAwaiter().GetResult();
        InstalledBuild.RequireSafeMaintenance(settings, status.State, uninstall);
    }

    private static string PayloadHash(string key) => typeof(Program).Assembly
        .GetCustomAttributes<AssemblyMetadataAttribute>().Single(a => a.Key == key).Value!.ToUpperInvariant();

    private static void Deploy(string resource, string target, string hash, bool privileged = false)
    {
        using var input = typeof(Program).Assembly.GetManifestResourceStream(resource)
            ?? throw new InvalidDataException("This installer is incomplete.");
        EmbeddedPayload.ExtractVerified(input, target, hash);
        if (privileged) ProtectFile(target);
        if (InstallTransaction.Hash(target) != hash) throw new IOException("Installed file verification failed.");
    }

    private static void EnsureDesktop(string path)
    {
        SecureInstallPath.EnsureNoReparsePoints(path);
        var expected = new DirectorySecurity();
        expected.SetSecurityDescriptorSddlForm(DesktopAcl);
        var info = new DirectoryInfo(path);
        if (!info.Exists) info.Create(expected);
        SecureInstallPath.EnsureNoReparsePoints(path);
        const AccessControlSections sections = AccessControlSections.Owner | AccessControlSections.Access;
        var actual = info.GetAccessControl(sections);
        // Windows can add the auto-inherited flag to an otherwise identical protected ACL.
        if (!actual.AreAccessRulesProtected || actual.GetOwner(typeof(SecurityIdentifier)) is not SecurityIdentifier owner
            || !owner.IsWellKnown(WellKnownSidType.BuiltinAdministratorsSid)
            || new RawSecurityDescriptor(actual.GetSecurityDescriptorBinaryForm(), 0).DiscretionaryAcl is not { } acl
            || new RawSecurityDescriptor(expected.GetSecurityDescriptorBinaryForm(), 0).DiscretionaryAcl is not { } wanted
            || acl.Count != wanted.Count || !acl.Cast<GenericAce>().SequenceEqual(wanted.Cast<GenericAce>()))
            throw new UnauthorizedAccessException("The VaultDrop desktop directory has unexpected permissions.");
    }

    private static int Maintain(bool remove)
    {
        var assembly = typeof(Program).Assembly;
        if (!remove && !assembly.GetManifestResourceNames().Contains("VaultDrop.Install.Desktop"))
            throw new InvalidOperationException("Open the complete VaultDrop Windows installer.");
        if (!remove && (!OperatingSystem.IsWindowsVersionAtLeast(10, 0, 26100)
            || RuntimeInformation.OSArchitecture != Architecture.X64))
            throw new PlatformNotSupportedException("Use Windows 11 24H2 or later on an x64 PC with BitLocker management.");

        var prompt = remove
            ? "Remove VaultDrop and its unlock service?\n\nFirst check you have your 48-digit recovery key. Keep a copy of the installer. You will need to reinstall to use Hello again.\n\nYour vault, recovery key, settings and this PC's access are kept. Removal does not revoke this PC."
            : $"Install or repair VaultDrop {ProductBuild.Label} for this PC?\n\nLock the vault and exit VaultDrop first. Keep your 48-digit recovery key safe. Setup updates the desktop app and local unlock service together. Existing enrolment is kept.";
        if (MessageBox.Show(prompt, "VaultDrop", MessageBoxButtons.YesNo, MessageBoxIcon.Question,
                MessageBoxDefaultButton.Button2) != DialogResult.Yes) return 1223;
        if (Process.GetProcessesByName("VaultDrop").Length != 0)
            throw new InvalidOperationException("Lock the vault and exit VaultDrop from the notification area first.");

        var programs = Environment.GetFolderPath(Environment.SpecialFolder.ProgramFiles);
        var common = Environment.GetFolderPath(Environment.SpecialFolder.CommonApplicationData);
        var start = Environment.GetFolderPath(Environment.SpecialFolder.CommonPrograms);
        if (!new[] { programs, common, start }.All(Path.IsPathFullyQualified))
            throw new IOException("Windows could not locate its system folders.");
        var data = Path.Combine(common, "VaultDrop");
        var root = Path.Combine(programs, "VaultDrop");
        var bin = Path.Combine(root, "Broker");
        var desktop = Path.Combine(programs, "VaultDrop Desktop");
        var app = Path.Combine(desktop, "VaultDrop.exe");
        var helper = Path.Combine(desktop, "VaultDrop.Setup.exe");
        var notices = Path.Combine(desktop, "ThirdPartyNotices.txt");
        var link = Path.Combine(start, "VaultDrop.lnk");
        var broker = Path.Combine(bin, "VaultDrop.Broker.exe");
        var settings = Path.Combine(data, "broker.json");
        var record = Path.Combine(data, "installed.json");
        using var privilege = PrivilegeScope.Enable("SeRestorePrivilege");
        EnsureSystemOwnedDirectory(data);
        using var dataLock = SecureInstallPath.LockDirectory(data);
        using var exclusive = MaintenanceLock(data);
        EnsureSystemOwnedDirectory(root);
        EnsureSystemOwnedDirectory(bin);
        EnsureDesktop(desktop);
        using var binLock = SecureInstallPath.LockDirectory(bin);
        using var desktopLock = SecureInstallPath.LockDirectory(desktop);
        using var startLock = SecureInstallPath.LockDirectory(start);
        var transaction = new InstallTransaction(data, [broker, app, helper, notices, link, record], ProtectFile);

        void Recover()
        {
            transaction.Recover(() =>
            {
                if (CheckService(broker, recovering: true)) StopService();
            }, snapshot =>
            {
                if (File.Exists(broker)) ValidatePrivilegedFile(broker);
                var exists = CheckServiceAfterRestore();
                if (exists && !snapshot.Service) RunSc("delete", BrokerEndpoint.ServiceName);
                if (snapshot.Service && (!exists || snapshot.Running))
                {
                    StartBroker(broker, exists);
                    if (!snapshot.Running) StopService();
                }
                Register(snapshot.Registered, app, helper);
            });
        }

        bool CheckServiceAfterRestore()
        {
            // The previous installation may have had no service binary.
            using var key = Registry.LocalMachine.OpenSubKey(@"SYSTEM\CurrentControlSet\Services\" + BrokerEndpoint.ServiceName);
            return key != null;
        }

        if (transaction.Pending && remove)
            throw new InvalidOperationException("Run the installer again to repair an interrupted update before removing VaultDrop.");
        Recover();
        var current = LoadBuild(data);
        using var registration = Registry.LocalMachine.OpenSubKey(Registration);
        var registered = registration != null;
        registration?.Dispose();
        if (!registered && (File.Exists(link) || File.Exists(app) || File.Exists(helper) || File.Exists(notices)))
            throw new InvalidOperationException("An existing file blocks installation. No files were replaced.");
        if (registered && current == null)
            throw new InvalidDataException("The protected installation record is missing.");
        if (remove && (!registered || current?.Number != ProductBuild.Number ||
            !string.Equals(Environment.ProcessPath, helper, StringComparison.OrdinalIgnoreCase)
            || InstallTransaction.Hash(helper) != current.SetupHash))
            throw new InvalidOperationException("Use the current VaultDrop entry in Installed Apps.");

        var next = remove ? current! : new InstalledBuild(ProductBuild.Number,
            PayloadHash(BrokerHashMetadataKey), PayloadHash("VaultDrop.Desktop.SHA256"), PayloadHash("VaultDrop.Uninstaller.SHA256"));
        current?.CheckUpgrade(next);
        var service = CheckService(broker);
        if (File.Exists(broker))
        {
            ValidatePrivilegedFile(broker);
            var info = FileVersionInfo.GetVersionInfo(broker);
            var version = new Version(info.FileMajorPart, info.FileMinorPart, info.FileBuildPart, info.FilePrivatePart);
            if (version > next.Number || (current != null && InstallTransaction.Hash(broker) != current.BrokerHash)
                || (current == null && (version != new Version(1, 0, 0, 0) || !service)))
                throw new InvalidDataException("The protected service is newer than expected or has changed.");
        }
        if (service && !File.Exists(settings))
            throw new InvalidDataException("The service settings are missing. Setup cannot safely continue.");
        if (File.Exists(settings)) VerifyClosed(ReadSettings(settings), remove);

        using var controller = new ServiceController(BrokerEndpoint.ServiceName);
        var running = service && controller.Status == ServiceControllerStatus.Running;
        controller.Dispose();
        transaction.Begin(service, running, registered);
        try
        {
            if (service) StopService();
            if (File.Exists(settings)) VerifyClosed(ReadSettings(settings), remove);
            if (remove)
            {
                File.Delete(link);
                File.Delete(app);
                File.Delete(notices);
                File.Delete(broker);
                File.Delete(Path.Combine(data, "broker.ready"));
                Register(false, app, helper);
                if (service) RunSc("delete", BrokerEndpoint.ServiceName);
                // Move only the running uninstaller, never a reusable path.
                var retiring = Path.Combine(bin, "retired-" + Guid.NewGuid().ToString("N") + ".exe");
                File.Move(helper, retiring);
                if (!MoveFileEx(retiring, null, 4)) throw new Win32Exception(Marshal.GetLastWin32Error());
            }
            else
            {
                Deploy(BrokerResourceName, broker, next.BrokerHash, true);
                Deploy("VaultDrop.Install.Desktop", app, next.DesktopHash);
                Deploy("VaultDrop.Install.Uninstaller", helper, next.SetupHash);
                Deploy("VaultDrop.Install.Notices", notices, PayloadHash("VaultDrop.Notices.SHA256"));
                InstallTransaction.Replace(record, stream => JsonSerializer.Serialize(stream, next, JsonOptions));
                if (File.Exists(settings)) StartAndVerify(broker, service, data);
                CreateShortcut(link, app);
                Register(true, app, helper);
            }
            transaction.Commit();
        }
        catch
        {
            Recover();
            throw;
        }
        if (remove)
        {
            Environment.CurrentDirectory = Environment.SystemDirectory;
            desktopLock.Dispose();
            if (!Directory.EnumerateFileSystemEntries(desktop).Any()) Directory.Delete(desktop);
        }
        MessageBox.Show(remove
            ? "VaultDrop was removed. Restart Windows to finish cleanup. Your vault and device enrolment are kept."
            : "VaultDrop is installed. Open it from Start using your normal Windows account.",
            "VaultDrop", MessageBoxButtons.OK, MessageBoxIcon.Information);
        return 0;
    }

    private static void StartAndVerify(string broker, bool service, string data)
    {
        var marker = Path.Combine(data, "broker.ready");
        File.Delete(marker);
        StartBroker(broker, service);
        using var controller = new ServiceController(BrokerEndpoint.ServiceName);
        var timeout = Stopwatch.StartNew();
        while (timeout.Elapsed < TimeSpan.FromSeconds(60))
        {
            controller.Refresh();
            if (controller.Status != ServiceControllerStatus.Running) break;
            if (File.Exists(marker) && File.ReadAllText(marker) == ProductBuild.ProtocolIdentity) return;
            Thread.Sleep(250);
        }
        throw new InvalidOperationException("The new unlock service did not become ready. Run setup again to repair it.");
    }

    private static void Register(bool installed, string app, string helper)
    {
        if (!installed) { Registry.LocalMachine.DeleteSubKey(Registration, false); return; }
        using var key = Registry.LocalMachine.CreateSubKey(Registration);
        key.SetValue("DisplayName", "VaultDrop");
        key.SetValue("DisplayVersion", FileVersionInfo.GetVersionInfo(app).ProductVersion!);
        key.SetValue("Publisher", "Craig McCart");
        key.SetValue("DisplayIcon", Quote(app) + ",0");
        key.SetValue("InstallLocation", Path.GetDirectoryName(app)!);
        key.SetValue("UninstallString", Quote(helper) + " uninstall");
        key.SetValue("NoModify", 1);
        key.SetValue("NoRepair", 1);
        key.Flush();
    }

    private static void CreateShortcut(string path, string app)
    {
        SecureInstallPath.EnsureNoReparsePoints(path);
        dynamic shell = Activator.CreateInstance(Type.GetTypeFromProgID("WScript.Shell", true)!)!;
        dynamic shortcut = shell.CreateShortcut(path);
        shortcut.TargetPath = app;
        shortcut.WorkingDirectory = Path.GetDirectoryName(app)!;
        shortcut.IconLocation = app + ",0";
        shortcut.Save();
        if (!File.Exists(path)) throw new IOException("Could not create the Start menu shortcut.");
    }

    [DllImport("kernel32.dll", EntryPoint = "MoveFileExW", CharSet = CharSet.Unicode, SetLastError = true)]
    private static extern bool MoveFileEx(string path, string? destination, uint flags);
}
