namespace VaultDrop.Core.Engine;

public interface IProcessRunner
{
    Task<ProcessResult> RunAsync(string fileName, string arguments, string? stdin = null, CancellationToken ct = default);

    Task<ProcessResult> RunBinaryAsync(string fileName, string arguments,
        ReadOnlyMemory<byte> stdin, CancellationToken ct = default) =>
        throw new NotSupportedException("This process runner does not support binary standard input.");
}
