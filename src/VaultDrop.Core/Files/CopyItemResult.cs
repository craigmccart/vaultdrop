namespace VaultDrop.Core.Files;

public sealed record CopyItemResult(string Source, string Dest, long Bytes, bool Verified, bool SourceDeleted, string? Error);
