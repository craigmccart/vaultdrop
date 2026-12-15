using System.ComponentModel;
using System.Runtime.InteropServices;
using Microsoft.Win32.SafeHandles;

namespace VaultDrop.Broker;

internal interface ISystemSleepBlocker : IDisposable
{
    void HoldWhileVaultIsOpen();
    void Release();
}

/// <summary>
/// Prevents automatic system sleep while plaintext is mounted. Windows can
/// still honour an explicit user-forced sleep or hibernate request, so the
/// service also handles the suspend notification as a best-effort fail-lock.
/// </summary>
internal sealed class SystemSleepBlocker : ISystemSleepBlocker
{
    private const uint ReasonContextVersion = 0;
    private const uint SimpleString = 0x00000001;
    private readonly object _gate = new();
    private SafePowerRequestHandle? _request;
    private bool _held;

    public void HoldWhileVaultIsOpen()
    {
        lock (_gate)
        {
            if (_held) return;
            _request ??= CreateRequest();
            if (!PowerSetRequest(_request, PowerRequestType.SystemRequired))
                throw new Win32Exception(Marshal.GetLastWin32Error(),
                    "Windows could not prevent automatic sleep while the vault is open.");
            _held = true;
        }
    }

    public void Release()
    {
        lock (_gate)
        {
            if (!_held || _request is null) return;
            if (!PowerClearRequest(_request, PowerRequestType.SystemRequired))
                throw new Win32Exception(Marshal.GetLastWin32Error(),
                    "Windows could not clear VaultDrop's sleep request.");
            _held = false;
        }
    }

    public void Dispose()
    {
        lock (_gate)
        {
            if (_held && _request is not null)
                _ = PowerClearRequest(_request, PowerRequestType.SystemRequired);
            _held = false;
            _request?.Dispose();
            _request = null;
        }
    }

    private static SafePowerRequestHandle CreateRequest()
    {
        var reason = Marshal.StringToHGlobalUni(
            "VaultDrop is unlocked. Automatic sleep is blocked until the vault is locked.");
        try
        {
            var context = new ReasonContext
            {
                Version = ReasonContextVersion,
                Flags = SimpleString,
                SimpleReasonString = reason,
            };
            var handle = PowerCreateRequest(ref context);
            if (handle.IsInvalid)
            {
                var error = Marshal.GetLastWin32Error();
                handle.Dispose();
                throw new Win32Exception(error,
                    "Windows could not create VaultDrop's automatic-sleep safeguard.");
            }
            return handle;
        }
        finally { Marshal.FreeHGlobal(reason); }
    }

    [StructLayout(LayoutKind.Sequential)]
    private struct ReasonContext
    {
        public uint Version;
        public uint Flags;
        public IntPtr SimpleReasonString;
    }

    // Values from minwinbase.h POWER_REQUEST_TYPE. Zero is DisplayRequired,
    // which a session-0 service cannot set - Windows refuses and the vault
    // fail-locked on its first real unlock. SystemRequired is 1. Field bug;
    // the constant is pinned by a unit test.
    internal enum PowerRequestType
    {
        DisplayRequired = 0,
        SystemRequired = 1,
    }

    private sealed class SafePowerRequestHandle : SafeHandleZeroOrMinusOneIsInvalid
    {
        private SafePowerRequestHandle() : base(ownsHandle: true) { }
        protected override bool ReleaseHandle() => CloseHandle(handle);
    }

    [DllImport("kernel32.dll", SetLastError = true)]
    private static extern SafePowerRequestHandle PowerCreateRequest(ref ReasonContext context);

    [DllImport("kernel32.dll", SetLastError = true)]
    [return: MarshalAs(UnmanagedType.Bool)]
    private static extern bool PowerSetRequest(SafePowerRequestHandle powerRequest,
        PowerRequestType requestType);

    [DllImport("kernel32.dll", SetLastError = true)]
    [return: MarshalAs(UnmanagedType.Bool)]
    private static extern bool PowerClearRequest(SafePowerRequestHandle powerRequest,
        PowerRequestType requestType);

    [DllImport("kernel32.dll")]
    [return: MarshalAs(UnmanagedType.Bool)]
    private static extern bool CloseHandle(IntPtr handle);
}
