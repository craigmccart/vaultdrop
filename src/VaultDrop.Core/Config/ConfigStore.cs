using System.Text.Json;

namespace VaultDrop.Core.Config;

public sealed class ConfigStore
{
    private static readonly JsonSerializerOptions Opts = new() { WriteIndented = true };
    private readonly string _path;
    private readonly string _backupPath;

    public ConfigStore(string? baseDir = null)
    {
        var dir = baseDir ?? Path.Combine(
            Environment.GetFolderPath(Environment.SpecialFolder.LocalApplicationData), "VaultDrop");
        Directory.CreateDirectory(dir);
        _path = Path.Combine(dir, "config.json");
        _backupPath = Path.Combine(dir, "config.json.bak");
    }

    public VaultConfig Load()
    {
        var config = TryLoad(_path) ?? TryLoad(_backupPath) ?? new VaultConfig();
        config.AutoLockMinutes = Math.Clamp(config.AutoLockMinutes, 1, 60);
        return config;
    }

    public void Save(VaultConfig config)
    {
        ArgumentNullException.ThrowIfNull(config);
        var directory = Path.GetDirectoryName(_path)!;
        var temporaryPath = Path.Combine(directory,
            $"config.{Guid.NewGuid():N}.tmp");
        try
        {
            var json = JsonSerializer.SerializeToUtf8Bytes(config, Opts);
            using (var stream = new FileStream(temporaryPath, FileMode.CreateNew,
                       FileAccess.Write, FileShare.None, 4096,
                       FileOptions.WriteThrough))
            {
                stream.Write(json);
                stream.Flush(flushToDisk: true);
            }

            if (File.Exists(_path))
                File.Replace(temporaryPath, _path, _backupPath,
                    ignoreMetadataErrors: true);
            else
                File.Move(temporaryPath, _path);
        }
        finally
        {
            try { File.Delete(temporaryPath); }
            catch (Exception ex) when (ex is IOException or UnauthorizedAccessException) { }
        }
    }

    private static VaultConfig? TryLoad(string path)
    {
        if (!File.Exists(path)) return null;
        try
        {
            return JsonSerializer.Deserialize<VaultConfig>(File.ReadAllText(path));
        }
        catch (JsonException) { return null; }
    }
}
