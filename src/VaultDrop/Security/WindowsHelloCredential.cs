using System.IO;
using System.Runtime.InteropServices;
using System.Runtime.Versioning;
using System.Security.Cryptography;
using System.Text;
using System.Windows;
using System.Windows.Interop;
using Windows.Security.Credentials;
using Windows.Security.Cryptography;
using Windows.Security.Cryptography.Core;

namespace VaultDrop.Security;

public enum WindowsHelloCredentialSlot { A, B }

public sealed record PreparedWindowsHelloCredential(
    WindowsHelloCredentialSlot Slot,
    byte[] PublicKey);

public interface IWindowsHelloCredential
{
    Task<byte[]> GetOrEnrolAsync(Window owner);
    IReadOnlyList<WindowsHelloCredentialSlot> GetUnlockCandidates();
    Task<byte[]?> SignAsync(Window owner, byte[] payload,
        WindowsHelloCredentialSlot? slot = null);
    Task<PreparedWindowsHelloCredential> PrepareReplacementAsync(Window owner);
    Task CommitReplacementAsync(PreparedWindowsHelloCredential replacement);
    Task CancelReplacementAsync(PreparedWindowsHelloCredential replacement);
    Task ConfirmActiveAsync(WindowsHelloCredentialSlot slot);
}

public sealed class WindowsHelloException : Exception
{
    public WindowsHelloException(string message) : base(message) { }
    public WindowsHelloException(string message, Exception innerException)
        : base(message, innerException) { }
}

/// <summary>
/// Narrow adapter around KeyCredentialManager. Tests replace this boundary so
/// no Windows Hello prompt or credential is touched.
/// </summary>
public interface IWindowsHelloPlatform
{
    Task<bool> IsSupportedAsync();
    Task<byte[]?> TryGetPublicKeyAsync(string credentialName);
    Task<byte[]> CreateOrReplaceAsync(Window owner, string credentialName);
    Task<byte[]?> SignAsync(Window owner, string credentialName, byte[] payload);
    Task DeleteAsync(string credentialName);
}

[SupportedOSPlatform("windows10.0.10240")]
public sealed class WindowsHelloCredential : IWindowsHelloCredential
{
    private const string SlotAName = "VaultDrop.WindowsHello.v1";
    private const string SlotBName = "VaultDrop.WindowsHello.v2";

    private readonly IWindowsHelloPlatform _platform;
    private readonly HelloSlotMarkerStore _markers;

    public WindowsHelloCredential()
        : this(new WindowsHelloPlatform(), stateDirectory: null) { }

    public WindowsHelloCredential(IWindowsHelloPlatform platform, string? stateDirectory = null)
    {
        _platform = platform ?? throw new ArgumentNullException(nameof(platform));
        _markers = new HelloSlotMarkerStore(stateDirectory);
    }

    public async Task<byte[]> GetOrEnrolAsync(Window owner)
    {
        await EnsureSupportedAsync();
        var state = _markers.Load();
        var existing = await _platform.TryGetPublicKeyAsync(Name(state.Active));
        if (existing is not null)
        {
            if (!_markers.Exists) _markers.Save(state);
            return existing;
        }

        var created = await _platform.CreateOrReplaceAsync(owner, Name(state.Active));
        _markers.Save(new HelloSlotState(state.Active, null));
        return created;
    }

    public IReadOnlyList<WindowsHelloCredentialSlot> GetUnlockCandidates()
    {
        var state = _markers.Load();
        return state.Pending is { } pending
            ? [pending, state.Active]
            : [state.Active];
    }

    public async Task<byte[]?> SignAsync(Window owner, byte[] payload,
        WindowsHelloCredentialSlot? slot = null)
    {
        ArgumentNullException.ThrowIfNull(payload);
        await EnsureSupportedAsync();
        var selected = slot ?? _markers.Load().Active;
        return await _platform.SignAsync(owner, Name(selected), payload);
    }

    public async Task<PreparedWindowsHelloCredential> PrepareReplacementAsync(Window owner)
    {
        await EnsureSupportedAsync();
        var state = _markers.Load();

        // A previous process may have stopped after creating the pending key.
        // Reuse it rather than deleting a key the broker may already trust.
        if (state.Pending is { } existingPending)
        {
            var existingKey = await _platform.TryGetPublicKeyAsync(Name(existingPending));
            if (existingKey is not null)
                return new PreparedWindowsHelloCredential(existingPending, existingKey);

            _markers.Save(new HelloSlotState(state.Active, null));
            state = new HelloSlotState(state.Active, null);
        }

        var pending = Other(state.Active);
        var publicKey = await _platform.CreateOrReplaceAsync(owner, Name(pending));
        try
        {
            _markers.Save(new HelloSlotState(state.Active, pending));
        }
        catch
        {
            await TryDeleteAsync(pending);
            throw;
        }
        return new PreparedWindowsHelloCredential(pending, publicKey);
    }

    public async Task CommitReplacementAsync(PreparedWindowsHelloCredential replacement)
    {
        ArgumentNullException.ThrowIfNull(replacement);
        var state = RequirePending(replacement);

        // The marker switches first. If deleting the retired key is interrupted,
        // the broker and local marker still agree on the new active slot.
        _markers.Save(new HelloSlotState(replacement.Slot, null));
        await TryDeleteAsync(state.Active);
    }

    public async Task CancelReplacementAsync(PreparedWindowsHelloCredential replacement)
    {
        ArgumentNullException.ThrowIfNull(replacement);
        var state = RequirePending(replacement);

        // Restore the marker before deleting the inactive key. A crash at either
        // point leaves the original active credential selected.
        _markers.Save(new HelloSlotState(state.Active, null));
        await TryDeleteAsync(replacement.Slot);
    }

    public async Task ConfirmActiveAsync(WindowsHelloCredentialSlot slot)
    {
        var state = _markers.Load();
        if (slot == state.Active)
        {
            if (state.Pending is { } stalePending)
            {
                _markers.Save(new HelloSlotState(state.Active, null));
                await TryDeleteAsync(stalePending);
            }
            return;
        }

        if (state.Pending == slot)
        {
            _markers.Save(new HelloSlotState(slot, null));
            await TryDeleteAsync(state.Active);
            return;
        }

        throw new WindowsHelloException(
            "The Windows Hello credential slot is no longer part of the active recovery transaction.");
    }

    private HelloSlotState RequirePending(PreparedWindowsHelloCredential replacement)
    {
        var state = _markers.Load();
        if (state.Pending != replacement.Slot)
            throw new WindowsHelloException(
                "The pending Windows Hello credential is no longer available. Start recovery again.");
        return state;
    }

    private async Task EnsureSupportedAsync()
    {
        if (!await _platform.IsSupportedAsync())
            throw new WindowsHelloException(
                "Windows Hello is not available for this Windows account. Set up a PIN or biometric in Windows Settings first.");
    }

    private async Task TryDeleteAsync(WindowsHelloCredentialSlot slot)
    {
        try { await _platform.DeleteAsync(Name(slot)); }
        catch
        {
            // The inactive key cannot unlock the vault after the broker and
            // marker switch. It will be replaced the next time this slot is used.
        }
    }

    private static WindowsHelloCredentialSlot Other(WindowsHelloCredentialSlot slot) =>
        slot == WindowsHelloCredentialSlot.A
            ? WindowsHelloCredentialSlot.B
            : WindowsHelloCredentialSlot.A;

    private static string Name(WindowsHelloCredentialSlot slot) =>
        slot == WindowsHelloCredentialSlot.A ? SlotAName : SlotBName;
}

internal sealed record HelloSlotState(
    WindowsHelloCredentialSlot Active,
    WindowsHelloCredentialSlot? Pending);

/// <summary>
/// Stores only slot letters, never key material. The same-directory rename is
/// atomic, so a terminated process leaves either the old or the new marker.
/// </summary>
internal sealed class HelloSlotMarkerStore
{
    [Flags]
    private enum MoveFileFlags : uint
    {
        ReplaceExisting = 0x1,
        WriteThrough = 0x8,
    }

    private readonly string _path;

    public HelloSlotMarkerStore(string? stateDirectory)
    {
        var directory = stateDirectory ?? Path.Combine(
            Environment.GetFolderPath(Environment.SpecialFolder.LocalApplicationData),
            "VaultDrop");
        _path = Path.Combine(directory, "hello-slot.v1");
    }

    public bool Exists => File.Exists(_path);

    public HelloSlotState Load()
    {
        if (!File.Exists(_path))
            return new HelloSlotState(WindowsHelloCredentialSlot.A, null);

        string marker;
        try { marker = File.ReadAllText(_path, Encoding.ASCII).Trim(); }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException)
        {
            throw new WindowsHelloException(
                "VaultDrop could not read its Windows Hello slot marker. Use the recovery key to repair enrolment.", ex);
        }

        return marker switch
        {
            "A" => new HelloSlotState(WindowsHelloCredentialSlot.A, null),
            "B" => new HelloSlotState(WindowsHelloCredentialSlot.B, null),
            "A>B" => new HelloSlotState(WindowsHelloCredentialSlot.A, WindowsHelloCredentialSlot.B),
            "B>A" => new HelloSlotState(WindowsHelloCredentialSlot.B, WindowsHelloCredentialSlot.A),
            _ => throw new WindowsHelloException(
                "VaultDrop's Windows Hello slot marker is invalid. Use the recovery key to repair enrolment."),
        };
    }

    public void Save(HelloSlotState state)
    {
        if (state.Pending == state.Active)
            throw new WindowsHelloException("The active and pending Windows Hello slots cannot be the same.");

        var directory = Path.GetDirectoryName(_path)
            ?? throw new WindowsHelloException("The Windows Hello slot-marker location is invalid.");
        var marker = state.Pending is { } pending
            ? $"{state.Active}>{pending}"
            : state.Active.ToString();
        var temporaryPath = Path.Combine(directory,
            $".{Path.GetFileName(_path)}.{RandomNumberGenerator.GetHexString(16)}.tmp");

        try
        {
            Directory.CreateDirectory(directory);
            var bytes = Encoding.ASCII.GetBytes(marker);
            using (var stream = new FileStream(temporaryPath, new FileStreamOptions
            {
                Mode = FileMode.CreateNew,
                Access = FileAccess.Write,
                Share = FileShare.None,
                Options = FileOptions.WriteThrough,
            }))
            {
                stream.Write(bytes);
                stream.Flush(flushToDisk: true);
            }
            if (!MoveFileEx(temporaryPath, _path,
                    MoveFileFlags.ReplaceExisting | MoveFileFlags.WriteThrough))
                throw new IOException(
                    "Windows could not durably commit the Windows Hello slot marker.",
                    new System.ComponentModel.Win32Exception(Marshal.GetLastWin32Error()));
        }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException)
        {
            throw new WindowsHelloException(
                "VaultDrop could not safely update its Windows Hello slot marker. The existing credential was retained.", ex);
        }
        finally
        {
            try { if (File.Exists(temporaryPath)) File.Delete(temporaryPath); }
            catch (IOException) { }
            catch (UnauthorizedAccessException) { }
        }
    }

    [DllImport("kernel32.dll", EntryPoint = "MoveFileExW",
        CharSet = CharSet.Unicode, SetLastError = true)]
    [return: MarshalAs(UnmanagedType.Bool)]
    private static extern bool MoveFileEx(string existingFileName,
        string newFileName, MoveFileFlags flags);
}

[SupportedOSPlatform("windows10.0.10240")]
internal sealed class WindowsHelloPlatform : IWindowsHelloPlatform
{
    public async Task<bool> IsSupportedAsync() =>
        OperatingSystem.IsWindowsVersionAtLeast(10, 0, 26100) && await KeyCredentialManager.IsSupportedAsync();

    public async Task<byte[]?> TryGetPublicKeyAsync(string credentialName)
    {
        var open = await KeyCredentialManager.OpenAsync(credentialName);
        return open.Status == KeyCredentialStatus.Success && open.Credential is not null
            ? PublicKey(open.Credential)
            : null;
    }

    public async Task<byte[]> CreateOrReplaceAsync(Window owner, string credentialName)
    {
        if (!OperatingSystem.IsWindowsVersionAtLeast(10, 0, 26100))
            throw new WindowsHelloException("Windows Hello requires Windows 11 version 24H2 or later.");
        var result = await KeyCredentialManager.RequestCreateForWindowAsync(GetWindowId(owner),
            credentialName, KeyCredentialCreationOption.ReplaceExisting);
        if (result.Status != KeyCredentialStatus.Success || result.Credential is null)
            throw new WindowsHelloException(StatusMessage(result.Status, "set up"));
        return PublicKey(result.Credential);
    }

    public async Task<byte[]?> SignAsync(Window owner, string credentialName, byte[] payload)
    {
        var open = await KeyCredentialManager.OpenAsync(credentialName);
        if (open.Status != KeyCredentialStatus.Success || open.Credential is null)
            throw new WindowsHelloException(
                "The enrolled Windows Hello key is unavailable. Use the recovery key to regain access and re-enrol Hello.");

        var buffer = CryptographicBuffer.CreateFromByteArray(payload);
        if (!OperatingSystem.IsWindowsVersionAtLeast(10, 0, 26100))
            throw new WindowsHelloException("Windows Hello requires Windows 11 version 24H2 or later.");
        var result = await open.Credential.RequestSignForWindowAsync(GetWindowId(owner), buffer);
        if (result.Status == KeyCredentialStatus.UserCanceled) return null;
        if (result.Status != KeyCredentialStatus.Success || result.Result is null)
            throw new WindowsHelloException(StatusMessage(result.Status, "approve"));
        CryptographicBuffer.CopyToByteArray(result.Result, out var signature);
        return signature;
    }

    public async Task DeleteAsync(string credentialName) =>
        await KeyCredentialManager.DeleteAsync(credentialName);

    private static byte[] PublicKey(KeyCredential credential)
    {
        var buffer = credential.RetrievePublicKey(CryptographicPublicKeyBlobType.BCryptPublicKey);
        CryptographicBuffer.CopyToByteArray(buffer, out var key);
        return key;
    }

    private static global::Windows.UI.WindowId GetWindowId(Window owner)
    {
        var hwnd = new WindowInteropHelper(owner).EnsureHandle();
        var hr = GetWindowIdFromWindow(hwnd, out var windowId);
        Marshal.ThrowExceptionForHR(hr);
        return windowId;
    }

    private static string StatusMessage(KeyCredentialStatus status, string verb) => status switch
    {
        KeyCredentialStatus.UserCanceled => $"Windows Hello was cancelled before it could {verb} VaultDrop.",
        KeyCredentialStatus.NotFound => "Windows Hello could not find this account's credential.",
        _ => $"Windows Hello could not {verb} VaultDrop ({status}).",
    };

    [DllImport("Windows.UI.dll")]
    private static extern int GetWindowIdFromWindow(IntPtr hwnd,
        out global::Windows.UI.WindowId windowId);
}
