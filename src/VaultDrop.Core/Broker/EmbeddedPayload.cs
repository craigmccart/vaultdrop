using System.Security.Cryptography;

namespace VaultDrop.Core.Broker;

internal static class EmbeddedPayload
{
    public static void Verify(Stream source, string expectedSha256)
    {
        ArgumentNullException.ThrowIfNull(source);
        if (!source.CanRead) throw new ArgumentException("The embedded payload stream is not readable.", nameof(source));
        var expected = ReadExpectedHash(expectedSha256);
        byte[]? actual = null;
        try
        {
            actual = SHA256.HashData(source);
            if (!CryptographicOperations.FixedTimeEquals(actual, expected))
                throw new CryptographicException("The embedded payload does not match this build's integrity manifest.");
        }
        finally
        {
            if (actual is not null) CryptographicOperations.ZeroMemory(actual);
            CryptographicOperations.ZeroMemory(expected);
        }
    }

    public static void ExtractVerified(Stream source, string destinationPath, string expectedSha256)
    {
        ArgumentNullException.ThrowIfNull(source);
        ArgumentException.ThrowIfNullOrWhiteSpace(destinationPath);
        if (!source.CanRead) throw new ArgumentException("The embedded payload stream is not readable.", nameof(source));

        var expected = ReadExpectedHash(expectedSha256);

        var destination = Path.GetFullPath(destinationPath);
        var directory = Path.GetDirectoryName(destination)
            ?? throw new ArgumentException("The payload destination has no parent directory.", nameof(destinationPath));
        if (!Directory.Exists(directory))
            throw new DirectoryNotFoundException("The payload destination directory does not exist.");
        SecureInstallPath.EnsureNoReparsePoints(destination);

        var temporary = destination + ".new-" + RandomNumberGenerator.GetHexString(16);
        byte[]? actual = null;
        try
        {
            using var hash = IncrementalHash.CreateHash(HashAlgorithmName.SHA256);
            using (var output = new FileStream(temporary, FileMode.CreateNew, FileAccess.Write, FileShare.None,
                       bufferSize: 81920, FileOptions.WriteThrough))
            {
                var buffer = new byte[81920];
                int read;
                while ((read = source.Read(buffer, 0, buffer.Length)) != 0)
                {
                    hash.AppendData(buffer, 0, read);
                    output.Write(buffer, 0, read);
                }
                CryptographicOperations.ZeroMemory(buffer);
                output.Flush(flushToDisk: true);
            }

            actual = hash.GetHashAndReset();
            if (!CryptographicOperations.FixedTimeEquals(actual, expected))
                throw new CryptographicException("The embedded payload does not match this build's integrity manifest.");

            SecureInstallPath.EnsureNoReparsePoints(destination);
            File.Move(temporary, destination, overwrite: true);
        }
        finally
        {
            if (File.Exists(temporary)) File.Delete(temporary);
            if (actual is not null) CryptographicOperations.ZeroMemory(actual);
            CryptographicOperations.ZeroMemory(expected);
        }
    }

    private static byte[] ReadExpectedHash(string expectedSha256)
    {
        try
        {
            if (string.IsNullOrWhiteSpace(expectedSha256) || expectedSha256.Length != 64)
                throw new FormatException();
            return Convert.FromHexString(expectedSha256);
        }
        catch (FormatException ex)
        {
            throw new ArgumentException("The embedded payload manifest contains an invalid SHA-256 hash.",
                nameof(expectedSha256), ex);
        }
    }
}
