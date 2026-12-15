using System.ComponentModel;
using System.IO.Pipes;
using System.Runtime.InteropServices;
using System.Runtime.Versioning;
using System.Security.AccessControl;
using System.Security.Principal;
using System.Text;
using Microsoft.Win32.SafeHandles;

namespace VaultDrop.Core.Broker;

public interface IBrokerServerVerifier
{
    void Verify(NamedPipeClientStream pipe);
}

public sealed record BrokerServerIdentity(
    int PipeProcessId,
    int ServiceProcessId,
    string UserSid,
    string ImagePath);

public static class BrokerServerTrustPolicy
{
    private const string LocalSystemSid = "S-1-5-18";

    public static void Verify(BrokerServerIdentity identity, string expectedExecutablePath)
    {
        ArgumentNullException.ThrowIfNull(identity);

        if (identity.PipeProcessId <= 0
            || identity.ServiceProcessId <= 0
            || identity.PipeProcessId != identity.ServiceProcessId)
            throw new UnauthorizedAccessException(
                "The pipe server is not the registered VaultDrop service process.");

        if (!string.Equals(identity.UserSid, LocalSystemSid, StringComparison.Ordinal))
            throw new UnauthorizedAccessException(
                "The VaultDrop broker service is not running as LocalSystem.");

        string actualPath;
        string expectedPath;
        try
        {
            if (!Path.IsPathFullyQualified(identity.ImagePath)
                || !Path.IsPathFullyQualified(expectedExecutablePath))
                throw new InvalidDataException();
            actualPath = Path.GetFullPath(identity.ImagePath);
            expectedPath = Path.GetFullPath(expectedExecutablePath);
        }
        catch (Exception ex) when (ex is ArgumentException or IOException or InvalidDataException
                                   or NotSupportedException)
        {
            throw new UnauthorizedAccessException(
                "The VaultDrop broker executable path could not be verified.", ex);
        }

        if (!string.Equals(actualPath, expectedPath, StringComparison.OrdinalIgnoreCase))
            throw new UnauthorizedAccessException(
                "The pipe server is not the installed VaultDrop broker executable.");
    }
}

[SupportedOSPlatform("windows")]
public static class BrokerPipeServerStreamFactory
{
    private const uint PipeAccessDuplex = 0x00000003;
    private const uint FileFlagFirstPipeInstance = 0x00080000;
    private const uint FileFlagOverlapped = 0x40000000;
    private const uint PipeRejectRemoteClients = 0x00000008;

    public static NamedPipeServerStream Create(string pipeName, string ownerSid,
        int maximumInstances, bool firstInstance)
    {
        ArgumentException.ThrowIfNullOrWhiteSpace(pipeName);
        if (maximumInstances is < 1 or > 254)
            throw new ArgumentOutOfRangeException(nameof(maximumInstances));

        var security = new PipeSecurity();
        security.SetAccessRuleProtection(isProtected: true, preserveInheritance: false);
        security.AddAccessRule(new PipeAccessRule(
            new SecurityIdentifier(WellKnownSidType.LocalSystemSid, null),
            PipeAccessRights.FullControl, AccessControlType.Allow));
        security.AddAccessRule(new PipeAccessRule(new SecurityIdentifier(ownerSid),
            PipeAccessRights.ReadWrite, AccessControlType.Allow));

        var descriptor = security.GetSecurityDescriptorBinaryForm();
        var pinnedDescriptor = GCHandle.Alloc(descriptor, GCHandleType.Pinned);
        try
        {
            var attributes = new SecurityAttributes
            {
                Length = Marshal.SizeOf<SecurityAttributes>(),
                SecurityDescriptor = pinnedDescriptor.AddrOfPinnedObject(),
                InheritHandle = 0,
            };
            var openMode = PipeAccessDuplex | FileFlagOverlapped;
            if (firstInstance) openMode |= FileFlagFirstPipeInstance;
            var bufferSize = checked((uint)PipeJsonProtocol.MaximumPayloadBytes + 4u);
            var handle = CreateNamedPipe(
                $@"\\.\pipe\{pipeName}",
                openMode,
                PipeRejectRemoteClients,
                checked((uint)maximumInstances),
                bufferSize,
                bufferSize,
                0,
                ref attributes);
            if (handle.IsInvalid)
            {
                handle.Dispose();
                throw new Win32Exception(Marshal.GetLastWin32Error(),
                    "The protected VaultDrop broker pipe could not be created.");
            }

            try
            {
                return new NamedPipeServerStream(
                    PipeDirection.InOut, isAsync: true, isConnected: false, handle);
            }
            catch
            {
                handle.Dispose();
                throw;
            }
        }
        finally { pinnedDescriptor.Free(); }
    }

    [StructLayout(LayoutKind.Sequential)]
    private struct SecurityAttributes
    {
        public int Length;
        public IntPtr SecurityDescriptor;
        public int InheritHandle;
    }

    [DllImport("kernel32.dll", EntryPoint = "CreateNamedPipeW",
        CharSet = CharSet.Unicode, SetLastError = true)]
    private static extern SafePipeHandle CreateNamedPipe(
        string name,
        uint openMode,
        uint pipeMode,
        uint maximumInstances,
        uint outBufferSize,
        uint inBufferSize,
        uint defaultTimeout,
        ref SecurityAttributes securityAttributes);
}

public sealed class WindowsBrokerServerVerifier : IBrokerServerVerifier
{
    private const uint ScManagerConnect = 0x0001;
    private const uint ServiceQueryConfig = 0x0001;
    private const uint ServiceQueryStatus = 0x0004;
    private const uint ServiceRunning = 0x00000004;
    private const int ScStatusProcessInfo = 0;

    public static WindowsBrokerServerVerifier Instance { get; } = new();

    private readonly string _expectedExecutablePath;

    public WindowsBrokerServerVerifier()
    {
        var programFiles = Environment.GetFolderPath(Environment.SpecialFolder.ProgramFiles);
        if (string.IsNullOrWhiteSpace(programFiles))
            throw new PlatformNotSupportedException("The Windows Program Files directory is unavailable.");
        _expectedExecutablePath = Path.Combine(
            programFiles, "VaultDrop", "Broker", "VaultDrop.Broker.exe");
    }

    public void Verify(NamedPipeClientStream pipe)
    {
        ArgumentNullException.ThrowIfNull(pipe);
        if (!OperatingSystem.IsWindows())
            throw new PlatformNotSupportedException("The VaultDrop broker is available only on Windows.");
        if (!pipe.IsConnected)
            throw new InvalidOperationException("The broker pipe is not connected.");

        if (!GetNamedPipeServerProcessId(pipe.SafePipeHandle, out var serverProcessId))
            throw LastWin32Exception("The pipe server process could not be identified.");

        var registration = ReadServiceRegistration();
        var identity = CreateIdentityFromServiceRegistration(
            checked((int)serverProcessId), registration.ProcessId,
            registration.AccountName, registration.BinaryPath);
        BrokerServerTrustPolicy.Verify(identity, _expectedExecutablePath);
    }

    internal static BrokerServerIdentity CreateIdentityFromServiceRegistration(
        int pipeProcessId,
        int serviceProcessId,
        string serviceAccountName,
        string configuredBinaryPath)
    {
        ArgumentException.ThrowIfNullOrWhiteSpace(serviceAccountName);
        ArgumentException.ThrowIfNullOrWhiteSpace(configuredBinaryPath);

        var account = serviceAccountName.Trim();
        var accountSid = account.Equals("LocalSystem", StringComparison.OrdinalIgnoreCase)
            || account.Equals(@"NT AUTHORITY\SYSTEM", StringComparison.OrdinalIgnoreCase)
                ? "S-1-5-18"
                : account;
        var executablePath = ParseConfiguredBinaryPath(configuredBinaryPath);
        return new BrokerServerIdentity(
            pipeProcessId, serviceProcessId, accountSid, executablePath);
    }

    private static string ParseConfiguredBinaryPath(string configuredBinaryPath)
    {
        var value = configuredBinaryPath.Trim();
        if (value.Length < 3 || value[0] != '"')
            throw new UnauthorizedAccessException(
                "The VaultDrop broker service executable path is not safely quoted.");

        var closingQuote = value.IndexOf('"', 1);
        if (closingQuote <= 1 || value[(closingQuote + 1)..].Trim().Length != 0)
            throw new UnauthorizedAccessException(
                "The VaultDrop broker service executable path contains unexpected arguments.");

        return value[1..closingQuote];
    }

    private static ServiceRegistration ReadServiceRegistration()
    {
        var manager = OpenSCManager(null, null, ScManagerConnect);
        if (manager == IntPtr.Zero)
            throw LastWin32Exception("The Windows service manager could not be opened.");
        try
        {
            var service = OpenService(manager, BrokerEndpoint.ServiceName,
                ServiceQueryStatus | ServiceQueryConfig);
            if (service == IntPtr.Zero)
                throw LastWin32Exception("The VaultDrop broker service is not installed.");
            try
            {
                var status = new ServiceStatusProcess();
                var size = Marshal.SizeOf<ServiceStatusProcess>();
                if (!QueryServiceStatusEx(service, ScStatusProcessInfo, ref status, size, out _))
                    throw LastWin32Exception("The VaultDrop broker service status could not be read.");
                if (status.CurrentState != ServiceRunning || status.ProcessId == 0)
                    throw new UnauthorizedAccessException("The VaultDrop broker service is not running.");

                _ = QueryServiceConfig(service, IntPtr.Zero, 0, out var requiredBytes);
                if (requiredBytes <= 0)
                    throw LastWin32Exception(
                        "The VaultDrop broker service configuration size could not be read.");

                var buffer = Marshal.AllocHGlobal(requiredBytes);
                try
                {
                    if (!QueryServiceConfig(service, buffer, requiredBytes, out _))
                        throw LastWin32Exception(
                            "The VaultDrop broker service configuration could not be read.");
                    var config = Marshal.PtrToStructure<QueryServiceConfigData>(buffer);
                    var binaryPath = Marshal.PtrToStringUni(config.BinaryPathName);
                    var accountName = Marshal.PtrToStringUni(config.ServiceStartName);
                    if (string.IsNullOrWhiteSpace(binaryPath)
                        || string.IsNullOrWhiteSpace(accountName))
                        throw new UnauthorizedAccessException(
                            "The VaultDrop broker service registration is incomplete.");
                    return new ServiceRegistration(
                        checked((int)status.ProcessId), accountName, binaryPath);
                }
                finally { Marshal.FreeHGlobal(buffer); }
            }
            finally { _ = CloseServiceHandle(service); }
        }
        finally { _ = CloseServiceHandle(manager); }
    }

    private static Win32Exception LastWin32Exception(string message) =>
        new(Marshal.GetLastWin32Error(), message);

    [StructLayout(LayoutKind.Sequential)]
    private struct ServiceStatusProcess
    {
        public uint ServiceType;
        public uint CurrentState;
        public uint ControlsAccepted;
        public uint Win32ExitCode;
        public uint ServiceSpecificExitCode;
        public uint CheckPoint;
        public uint WaitHint;
        public uint ProcessId;
        public uint ServiceFlags;
    }

    [StructLayout(LayoutKind.Sequential)]
    private struct QueryServiceConfigData
    {
        public uint ServiceType;
        public uint StartType;
        public uint ErrorControl;
        public IntPtr BinaryPathName;
        public IntPtr LoadOrderGroup;
        public uint TagId;
        public IntPtr Dependencies;
        public IntPtr ServiceStartName;
        public IntPtr DisplayName;
    }

    private sealed record ServiceRegistration(
        int ProcessId, string AccountName, string BinaryPath);

    [DllImport("kernel32.dll", SetLastError = true)]
    [return: MarshalAs(UnmanagedType.Bool)]
    private static extern bool GetNamedPipeServerProcessId(
        SafePipeHandle pipe, out uint serverProcessId);

    [DllImport("advapi32.dll", CharSet = CharSet.Unicode, SetLastError = true)]
    private static extern IntPtr OpenSCManager(
        string? machineName, string? databaseName, uint desiredAccess);

    [DllImport("advapi32.dll", CharSet = CharSet.Unicode, SetLastError = true)]
    private static extern IntPtr OpenService(
        IntPtr serviceManager, string serviceName, uint desiredAccess);

    [DllImport("advapi32.dll", SetLastError = true)]
    [return: MarshalAs(UnmanagedType.Bool)]
    private static extern bool QueryServiceStatusEx(
        IntPtr service, int infoLevel, ref ServiceStatusProcess buffer,
        int bufferSize, out int bytesNeeded);

    [DllImport("advapi32.dll", CharSet = CharSet.Unicode, SetLastError = true)]
    [return: MarshalAs(UnmanagedType.Bool)]
    private static extern bool QueryServiceConfig(
        IntPtr service, IntPtr queryServiceConfig, int bufferSize, out int bytesNeeded);

    [DllImport("advapi32.dll")]
    [return: MarshalAs(UnmanagedType.Bool)]
    private static extern bool CloseServiceHandle(IntPtr serviceHandle);
}
