namespace VaultDrop.Core.Files;

/// <summary>One top-level entry in the mounted vault. Metadata only.</summary>
public sealed record VaultEntry(
    string Name, bool IsFolder, long? SizeBytes, DateTime ModifiedLocal, string FullPath);

/// <summary>
/// Read-only, top-level enumeration of an unlocked vault for display. Never
/// opens file streams: names, sizes and timestamps are metadata reads, so the
/// list can be shown without touching content. Enumeration runs off the
/// dispatcher, and any I/O failure returns an empty list because the volume
/// can legitimately vanish mid-call when auto-lock dismounts it.
/// </summary>
public sealed class VaultContentsService
{
    public Task<IReadOnlyList<VaultEntry>> ListRootAsync(string root, CancellationToken ct = default)
        => Task.Run<IReadOnlyList<VaultEntry>>(() =>
        {
            try
            {
                var options = new EnumerationOptions
                {
                    RecurseSubdirectories = false,
                    IgnoreInaccessible = true,
                    // Hidden|Temporary also hides CopyService's in-flight
                    // .vaultdrop-partial-*.tmp files, so half-written copies
                    // never appear as vault contents.
                    AttributesToSkip = FileAttributes.Hidden | FileAttributes.System
                        | FileAttributes.Temporary | FileAttributes.ReparsePoint,
                };
                return new DirectoryInfo(root)
                    .EnumerateFileSystemInfos("*", options)
                    .Select(info => new VaultEntry(
                        info.Name,
                        info is DirectoryInfo,
                        (info as FileInfo)?.Length,
                        info.LastWriteTime,
                        info.FullName))
                    .OrderByDescending(entry => entry.IsFolder)
                    .ThenBy(entry => entry.Name, StringComparer.OrdinalIgnoreCase)
                    .ToList();
            }
            catch (Exception ex) when (ex is IOException or DirectoryNotFoundException
                or UnauthorizedAccessException or ArgumentException or NotSupportedException)
            {
                return Array.Empty<VaultEntry>();
            }
        }, ct);
}
