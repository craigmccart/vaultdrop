using System.Security.Cryptography;

namespace VaultDrop.Core.Files;

/// <summary>
/// Copies dropped files/folders into the vault. Every copy is verified by
/// SHA-256 before it counts; in move mode the source is deleted only after
/// its copy verifies. Name collisions get " (2)" suffixes, never overwrites.
/// </summary>
public sealed class CopyService
{
    private readonly Func<string, Stream> _openSource;

    public CopyService() : this(path => new FileStream(path, new FileStreamOptions
    {
        Mode = FileMode.Open,
        Access = FileAccess.Read,
        Share = FileShare.Read,
        Options = FileOptions.Asynchronous | FileOptions.SequentialScan,
    }))
    { }

    internal CopyService(Func<string, Stream> openSource) =>
        _openSource = openSource ?? throw new ArgumentNullException(nameof(openSource));

    private static readonly EnumerationOptions SafeRecursiveEnumeration = new()
    {
        RecurseSubdirectories = true,
        IgnoreInaccessible = false,
        ReturnSpecialDirectories = false,
        AttributesToSkip = FileAttributes.ReparsePoint,
    };

    public static long MeasureBytes(IEnumerable<string> paths, string? forbiddenPath = null)
    {
        long total = 0;
        var fullForbiddenPath = string.IsNullOrWhiteSpace(forbiddenPath)
            ? null
            : Path.GetFullPath(forbiddenPath);
        FileSystemIdentity? forbiddenIdentity = null;
        if (fullForbiddenPath is not null
            && FileSystemIdentity.TryFromPath(fullForbiddenPath, out var measuredIdentity))
            forbiddenIdentity = measuredIdentity;
        foreach (var p in paths)
        {
            if (fullForbiddenPath is not null && ContainsPath(p, fullForbiddenPath)) continue;
            if (File.Exists(p))
            {
                if (forbiddenIdentity is not null
                    && FileSystemIdentity.TryFromPath(p, out var identity)
                    && identity == forbiddenIdentity) continue;
                total += new FileInfo(p).Length;
            }
            else if (Directory.Exists(p) && !ContainsReparsePoint(p))
                foreach (var file in Directory.EnumerateFiles(p, "*", SafeRecursiveEnumeration))
                {
                    if (forbiddenIdentity is not null
                        && FileSystemIdentity.TryFromPath(file, out var identity)
                        && identity == forbiddenIdentity) continue;
                    total += new FileInfo(file).Length;
                }
        }
        return total;
    }

    public async Task<IReadOnlyList<CopyItemResult>> CopyAsync(
        IReadOnlyList<string> paths, string destRoot, bool move, string? forbiddenPath = null,
        CancellationToken ct = default)
    {
        var results = new List<CopyItemResult>();
        var sourceDirs = new List<string>();
        var fullDestRoot = Path.GetFullPath(destRoot);
        var fullForbiddenPath = string.IsNullOrWhiteSpace(forbiddenPath)
            ? null
            : Path.GetFullPath(forbiddenPath);
        FileSystemIdentity? forbiddenIdentity = null;
        if (fullForbiddenPath is not null)
        {
            try
            {
                if (!File.Exists(fullForbiddenPath))
                    throw new FileNotFoundException("The configured vault file is missing.", fullForbiddenPath);
                forbiddenIdentity = FileSystemIdentity.FromPath(fullForbiddenPath);
            }
            catch (Exception ex) when (ex is IOException or UnauthorizedAccessException)
            {
                return paths.Select(path => new CopyItemResult(path, "", 0, false, false,
                    $"The vault file identity could not be verified: {ex.Message}")).ToList();
            }
        }
        Directory.CreateDirectory(fullDestRoot);
        if (ContainsReparsePoint(fullDestRoot))
            throw new IOException("The vault destination contains a symbolic link or junction.");

        foreach (var path in paths)
        {
            if ((File.Exists(path) || Directory.Exists(path)) && IsSameOrDescendant(path, fullDestRoot))
            {
                results.Add(new CopyItemResult(path, "", 0, false, false,
                    "Source is already inside the vault."));
                continue;
            }

            if (fullForbiddenPath is not null && ContainsPath(path, fullForbiddenPath))
            {
                results.Add(new CopyItemResult(path, "", 0, false, false,
                    "The vault file itself cannot be copied into the mounted vault."));
                continue;
            }

            if ((File.Exists(path) || Directory.Exists(path)) && ContainsReparsePoint(path))
            {
                results.Add(new CopyItemResult(path, "", 0, false, false,
                    "The source contains a symbolic link or junction and was not followed."));
                continue;
            }

            if (File.Exists(path))
            {
                results.Add(await CopyOneAsync(path, Path.Combine(fullDestRoot, Path.GetFileName(path)),
                    fullDestRoot, forbiddenIdentity, move, ct));
            }
            else if (Directory.Exists(path))
            {
                sourceDirs.Add(path);
                var baseName = Path.GetFileName(Path.TrimEndingDirectorySeparator(path));
                foreach (var file in Directory.EnumerateFiles(path, "*", SafeRecursiveEnumeration))
                {
                    var relative = Path.GetRelativePath(path, file);
                    results.Add(await CopyOneAsync(file, Path.Combine(fullDestRoot, baseName, relative),
                        fullDestRoot, forbiddenIdentity, move, ct));
                }
            }
            else
            {
                results.Add(new CopyItemResult(path, "", 0, false, false, "Source not found."));
            }
        }

        if (move)
            foreach (var dir in sourceDirs) PruneEmptyDirs(dir);
        return results;
    }

    private static bool IsSameOrDescendant(string candidate, string root)
    {
        var fullCandidate = Path.TrimEndingDirectorySeparator(Path.GetFullPath(candidate));
        var fullRoot = Path.TrimEndingDirectorySeparator(root);
        if (fullCandidate.Equals(fullRoot, StringComparison.OrdinalIgnoreCase)) return true;

        var rootPrefix = Path.EndsInDirectorySeparator(fullRoot)
            ? fullRoot
            : fullRoot + Path.DirectorySeparatorChar;
        return fullCandidate.StartsWith(rootPrefix, StringComparison.OrdinalIgnoreCase);
    }

    private static bool ContainsPath(string source, string forbiddenPath)
    {
        var fullSource = Path.GetFullPath(source);
        if (File.Exists(fullSource))
            return fullSource.Equals(forbiddenPath, StringComparison.OrdinalIgnoreCase);
        return Directory.Exists(fullSource) && IsSameOrDescendant(forbiddenPath, fullSource);
    }

    private async Task<CopyItemResult> CopyOneAsync(string source, string dest,
        string destRoot, FileSystemIdentity? forbiddenIdentity, bool move, CancellationToken ct)
    {
        string? createdPath = null;
        string? temporaryPath = null;
        try
        {
            if (ContainsReparsePoint(source))
                throw new IOException("The source contains a symbolic link or junction.");
            Directory.CreateDirectory(Path.GetDirectoryName(dest)!);
            if (ContainsReparsePoint(Path.GetDirectoryName(dest)!))
                throw new IOException("The vault destination contains a symbolic link or junction.");

            long bytes;
            FileSystemIdentity sourceIdentity;
            bool verified;
            await using (var input = _openSource(source))
            {
                sourceIdentity = input is FileStream fileInput
                    ? FileSystemIdentity.FromHandle(fileInput.SafeFileHandle, source)
                    : FileSystemIdentity.FromPath(source);
                if (forbiddenIdentity is not null && sourceIdentity == forbiddenIdentity)
                    throw new IOException("The vault file itself cannot be copied into the mounted vault.");

                bytes = input.Length;
                var temporary = CreateTemporaryDestination(Path.GetDirectoryName(dest)!);
                temporaryPath = temporary.Path;
                await using var output = temporary.Stream;
                await input.CopyToAsync(output, ct);
                await output.FlushAsync(ct);
                input.Position = 0;
                output.Position = 0;
                verified = await HashesMatchAsync(input, output, ct);
                if (verified)
                {
                    // Move mode may delete the only plaintext original immediately
                    // after publication. Make the verified bytes durable first.
                    output.Flush(flushToDisk: true);
                    dest = PublishUniqueDestination(temporaryPath, dest);
                    createdPath = dest;
                    temporaryPath = null;
                }
            }

            if (!verified)
            {
                TryDelete(temporaryPath);
                temporaryPath = null;
                return new CopyItemResult(source, dest, bytes, false, false,
                    "Copy verification failed; original untouched.");
            }
            if (ContainsReparsePoint(dest) || !IsSameOrDescendant(dest, destRoot))
                throw new IOException("The vault destination changed to a symbolic link or junction.");
            if (!move) return new CopyItemResult(source, dest, bytes, true, false, null);
            try
            {
                if (ContainsReparsePoint(source))
                    throw new IOException("The source changed to a symbolic link or junction; the original was left untouched.");
                if (FileSystemIdentity.FromPath(source) != sourceIdentity)
                    throw new IOException("The source changed after copying; the original was left untouched.");
                File.SetAttributes(source, FileAttributes.Normal);
                File.Delete(source);
                return new CopyItemResult(source, dest, bytes, true, true, null);
            }
            catch (Exception ex) when (ex is IOException or UnauthorizedAccessException)
            {
                return new CopyItemResult(source, dest, bytes, true, false, $"Copied, but the original could not be deleted: {ex.Message}");
            }
        }
        catch (Exception ex)
        {
            // A half-written file under the real name reads as a successful save.
            // Nothing unverified is allowed to survive in the vault.
            TryDelete(temporaryPath);
            TryDelete(createdPath);
            return new CopyItemResult(source, dest, 0, false, false, ex.Message);
        }
    }

    private static (string Path, FileStream Stream) CreateTemporaryDestination(string directory)
    {
        for (var attempt = 0; attempt < 32; attempt++)
        {
            var candidate = Path.Combine(directory, $".vaultdrop-partial-{Guid.NewGuid():N}.tmp");
            FileStream stream;
            try
            {
                stream = new FileStream(candidate, new FileStreamOptions
                {
                    Mode = FileMode.CreateNew,
                    Access = FileAccess.ReadWrite,
                    Share = FileShare.Delete,
                    Options = FileOptions.Asynchronous | FileOptions.SequentialScan,
                });
            }
            catch (IOException) when (File.Exists(candidate))
            {
                continue;
            }

            try
            {
                File.SetAttributes(candidate, FileAttributes.Hidden | FileAttributes.Temporary);
                return (candidate, stream);
            }
            catch
            {
                stream.Dispose();
                TryDelete(candidate);
                throw;
            }
        }
        throw new IOException("Could not reserve a temporary destination inside the vault.");
    }

    private static string PublishUniqueDestination(string temporaryPath, string dest)
    {
        var dir = Path.GetDirectoryName(dest)!;
        var stem = Path.GetFileNameWithoutExtension(dest);
        var ext = Path.GetExtension(dest);
        for (var n = 1; ; n++)
        {
            var candidate = n == 1 ? dest : Path.Combine(dir, $"{stem} ({n}){ext}");
            try
            {
                File.Move(temporaryPath, candidate, overwrite: false);
                try
                {
                    File.SetAttributes(candidate, FileAttributes.Normal);
                    return candidate;
                }
                catch
                {
                    TryDelete(candidate);
                    throw;
                }
            }
            catch (IOException) when (File.Exists(candidate)) { }
        }
    }

    private static async Task<bool> HashesMatchAsync(Stream a, Stream b, CancellationToken ct)
    {
        var ha = await SHA256.HashDataAsync(a, ct);
        var hb = await SHA256.HashDataAsync(b, ct);
        try { return CryptographicOperations.FixedTimeEquals(ha, hb); }
        finally
        {
            CryptographicOperations.ZeroMemory(ha);
            CryptographicOperations.ZeroMemory(hb);
        }
    }

    private static void TryDelete(string? path)
    {
        try { if (path is not null && File.Exists(path)) File.Delete(path); } catch { }
    }

    private static void PruneEmptyDirs(string root)
    {
        foreach (var dir in Directory.EnumerateDirectories(root, "*", SafeRecursiveEnumeration)
                                     .OrderByDescending(d => d.Length))
            try { if (!Directory.EnumerateFileSystemEntries(dir).Any()) Directory.Delete(dir); } catch { }
        try { if (Directory.Exists(root) && !Directory.EnumerateFileSystemEntries(root).Any()) Directory.Delete(root); } catch { }
    }

    private static bool ContainsReparsePoint(string path)
    {
        var current = Path.GetFullPath(path);
        if (!File.Exists(current) && !Directory.Exists(current))
            current = Path.GetDirectoryName(current) ?? current;

        while (!string.IsNullOrEmpty(current))
        {
            if ((File.GetAttributes(current) & FileAttributes.ReparsePoint) != 0) return true;
            var parent = Path.GetDirectoryName(Path.TrimEndingDirectorySeparator(current));
            if (string.IsNullOrEmpty(parent) || parent.Equals(current, StringComparison.OrdinalIgnoreCase)) break;
            current = parent;
        }
        return false;
    }
}
