using System.Text.Json;
using System.Text.Json.Serialization;
using System.Security.Cryptography;
using System.ComponentModel;
using System.Runtime.InteropServices;
using VaultDrop.Core.Broker;

namespace VaultDrop.Broker;

internal sealed class BrokerSettingsFileStore(string path) : IBrokerSettingsStore
{
    [Flags]
    private enum MoveFileFlags : uint
    {
        ReplaceExisting = 0x1,
        WriteThrough = 0x8,
    }

    private static readonly JsonSerializerOptions Options = new()
    {
        WriteIndented = true,
        UnmappedMemberHandling = JsonUnmappedMemberHandling.Disallow,
    };
    private readonly object _gate = new();

    public BrokerSettings Load()
    {
        lock (_gate)
        {
            var json = File.ReadAllText(path);
            return JsonSerializer.Deserialize<BrokerSettings>(json, Options)
                ?? throw new InvalidDataException("The broker settings file is empty.");
        }
    }

    public void Save(BrokerSettings settings)
    {
        lock (_gate)
        {
            var directory = Path.GetDirectoryName(path)
                ?? throw new InvalidOperationException("The broker settings path has no directory.");
            Directory.CreateDirectory(directory);
            var temporary = Path.Combine(directory,
                $".{Path.GetFileName(path)}.{RandomNumberGenerator.GetHexString(16)}.new");
            var json = JsonSerializer.SerializeToUtf8Bytes(settings, Options);
            try
            {
                using (var stream = new FileStream(temporary, new FileStreamOptions
                {
                    Mode = FileMode.CreateNew,
                    Access = FileAccess.Write,
                    Share = FileShare.None,
                    Options = FileOptions.WriteThrough,
                }))
                {
                    stream.Write(json);
                    stream.Flush(flushToDisk: true);
                }
                if (!MoveFileEx(temporary, path,
                        MoveFileFlags.ReplaceExisting | MoveFileFlags.WriteThrough))
                    throw new Win32Exception(Marshal.GetLastWin32Error(),
                        "The durable broker settings commit failed.");
            }
            finally
            {
                CryptographicOperations.ZeroMemory(json);
                try { if (File.Exists(temporary)) File.Delete(temporary); }
                catch (IOException) { }
                catch (UnauthorizedAccessException) { }
            }
        }
    }

    [DllImport("kernel32.dll", EntryPoint = "MoveFileExW",
        CharSet = CharSet.Unicode, SetLastError = true)]
    [return: MarshalAs(UnmanagedType.Bool)]
    private static extern bool MoveFileEx(string existingFileName,
        string newFileName, MoveFileFlags flags);
}
