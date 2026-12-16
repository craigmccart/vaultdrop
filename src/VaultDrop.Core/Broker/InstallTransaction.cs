using System.Security.Cryptography;
using System.Text.Json;

namespace VaultDrop.Core.Broker;

// The directory is pinned and restricted to SYSTEM and Administrators by Setup.
// Never take paths from a journal. Only fixed program files can be rolled back.
// Broker settings, vaults and credentials are deliberately outside this list.
internal sealed class InstallTransaction(string directory, string[] files, Action<string> protect)
{
    internal sealed record Snapshot(string?[] Hashes, bool Service, bool Running, bool Registered);
    private string Journal => Path.Combine(directory, "maintenance.json");
    private string Backup(int index) => Path.Combine(directory, $"rollback-{index}.bin");
    internal bool Pending => File.Exists(Journal);

    internal static string Hash(string file)
    {
        using var stream = File.OpenRead(file);
        return Convert.ToHexString(SHA256.HashData(stream));
    }

    internal static void Replace(string path, Action<FileStream> write, Action<string>? secure = null)
    {
        SecureInstallPath.EnsureNoReparsePoints(path);
        var temp = path + ".new-" + RandomNumberGenerator.GetHexString(24);
        try
        {
            using (var stream = new FileStream(temp, FileMode.CreateNew, FileAccess.Write, FileShare.None))
            {
                write(stream);
                stream.Flush(true);
            }
            secure?.Invoke(temp);
            File.Move(temp, path, true);
        }
        finally { File.Delete(temp); }
    }

    internal void Begin(bool service, bool running, bool registered)
    {
        if (Pending) throw new InvalidOperationException("An interrupted installation needs repair.");
        var hashes = new string?[files.Length];
        for (int i = 0; i < files.Length; ++i)
        {
            SecureInstallPath.EnsureNoReparsePoints(files[i]);
            if (!File.Exists(files[i])) continue;
            hashes[i] = Hash(files[i]);
            Replace(Backup(i), stream =>
            {
                using var input = File.OpenRead(files[i]);
                input.CopyTo(stream);
            });
            if (Hash(Backup(i)) != hashes[i]) throw new IOException("Could not verify the rollback copy.");
        }
        Replace(Journal, stream => JsonSerializer.Serialize(stream, new Snapshot(hashes, service, running, registered)));
    }

    internal void Recover(Action beforeRestore, Action<Snapshot> afterRestore)
    {
        if (!Pending) { Clean(); return; }
        var snapshot = JsonSerializer.Deserialize<Snapshot>(File.ReadAllBytes(Journal));
        if (snapshot?.Hashes?.Length != files.Length)
            throw new InvalidDataException("The installation record is incomplete.");
        for (int i = 0; i < files.Length; ++i)
            if (snapshot.Hashes[i] is string hash && Hash(Backup(i)) != hash)
                throw new InvalidDataException("The rollback copy could not be verified.");

        beforeRestore();
        for (int i = 0; i < files.Length; ++i)
        {
            var file = files[i];
            SecureInstallPath.EnsureNoReparsePoints(file);
            if (snapshot.Hashes[i] is not string hash) { File.Delete(file); continue; }
            if (File.Exists(file) && Hash(file) == hash)
            {
                // Power can fail between extraction and applying the final broker ACL.
                if (i == 0) protect(file);
                continue;
            }
            Replace(file, stream =>
            {
                using var input = File.OpenRead(Backup(i));
                input.CopyTo(stream);
            }, temp => { if (i == 0) protect(temp); });
            if (Hash(file) != hash) throw new IOException("Could not restore the previous installation.");
        }
        afterRestore(snapshot);
        Commit();
    }

    internal void Commit()
    {
        File.Delete(Journal);
        Clean();
    }

    private void Clean()
    {
        for (int i = 0; i < files.Length; ++i)
        {
            try { File.Delete(Backup(i)); }
            catch (IOException) { /* Retry on the next maintenance run. */ }
        }
    }
}
