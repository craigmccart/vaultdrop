// Proves that a built assembly really embeds the payload it claims to, by
// comparing three things that must agree: the bytes actually embedded, the
// hash the assembly declares in its metadata, and the standalone payload file
// the build produced.
//
// This lives in .NET rather than in build-release.ps1 because Windows
// PowerShell 5.1 runs on .NET Framework and cannot load a .NET 10 assembly to
// read its metadata. Running the check on the same runtime as the artefact is
// also simply the right place for it.
using System.IO;
using System.Linq;
using System.Reflection;
using System.Security.Cryptography;

if (args.Length != 4)
{
    Console.Error.WriteLine(
        "usage: VaultDrop.ReleaseCheck <assembly> <resourceName> <metadataKey> <payloadPath>");
    return 2;
}

var assemblyPath = args[0];
var resourceName = args[1];
var metadataKey = args[2];
var payloadPath = args[3];

try
{
    // Load from bytes so nothing is locked and no assembly resolution touches
    // the file's own directory.
    var assembly = Assembly.Load(File.ReadAllBytes(assemblyPath));

    var declared = assembly.GetCustomAttributes<AssemblyMetadataAttribute>()
        .Where(attribute => string.Equals(attribute.Key, metadataKey, StringComparison.Ordinal))
        .ToArray();
    if (declared.Length != 1)
    {
        Console.Error.WriteLine(
            $"Expected exactly one '{metadataKey}' metadata entry, found {declared.Length}.");
        return 1;
    }

    using var resource = assembly.GetManifestResourceStream(resourceName);
    if (resource is null)
    {
        Console.Error.WriteLine($"Missing embedded resource '{resourceName}'.");
        return 1;
    }

    var embeddedHash = Convert.ToHexString(SHA256.HashData(resource));
    var payloadHash = Convert.ToHexString(SHA256.HashData(File.ReadAllBytes(payloadPath)));
    var declaredHash = declared[0].Value ?? string.Empty;

    if (!string.Equals(embeddedHash, declaredHash, StringComparison.Ordinal) ||
        !string.Equals(embeddedHash, payloadHash, StringComparison.Ordinal))
    {
        Console.Error.WriteLine($"Embedded payload mismatch for '{resourceName}'.");
        Console.Error.WriteLine($"  embedded bytes : {embeddedHash}");
        Console.Error.WriteLine($"  declared in    : {declaredHash}");
        Console.Error.WriteLine($"  payload file   : {payloadHash}");
        return 1;
    }

    Console.WriteLine($"Verified {resourceName} = {embeddedHash}");
    return 0;
}
catch (Exception ex)
{
    Console.Error.WriteLine($"Embedded payload verification failed: {ex.Message}");
    return 1;
}
