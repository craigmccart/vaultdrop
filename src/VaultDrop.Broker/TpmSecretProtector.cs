using System.Security.Cryptography;
using VaultDrop.Core.Broker;
using VaultDrop.Core.Engine;

namespace VaultDrop.Broker;

/// <summary>
/// Uses the TPM-backed platform KSP when available. PCs without a ready TPM
/// fall back to a non-exportable machine key in the Windows software KSP.
/// </summary>
internal sealed class TpmSecretProtector : ISecretProtector
{
    private readonly FallbackMachineSecretProtector _inner;

    public TpmSecretProtector(string keyName = BrokerPaths.TpmKeyName) =>
        _inner = new FallbackMachineSecretProtector(new CngMachineSecretCipher(), keyName);

    public byte[] Protect(ReadOnlySpan<byte> plaintext) => _inner.Protect(plaintext);
    public byte[] Unprotect(ReadOnlySpan<byte> ciphertext) => _inner.Unprotect(ciphertext);
    public void Delete(ReadOnlySpan<byte> ciphertext) => _inner.Delete(ciphertext);

    public MachineSecretProtectionProvider InspectProtection(ReadOnlySpan<byte> ciphertext) =>
        _inner.InspectProtection(ciphertext) switch
        {
            MachineSecretProtection.Tpm => MachineSecretProtectionProvider.Tpm,
            MachineSecretProtection.Software => MachineSecretProtectionProvider.Software,
            _ => throw new CryptographicException("The wrapped-secret provider is invalid."),
        };
}

internal sealed class CngMachineSecretCipher : IMachineSecretCipher
{
    private static readonly CngProvider PlatformProvider = new("Microsoft Platform Crypto Provider");
    private static readonly CngProvider SoftwareProvider = new("Microsoft Software Key Storage Provider");

    public byte[] Encrypt(MachineSecretProtection protection, string keyName,
        ReadOnlySpan<byte> plaintext)
    {
        CngKey? key = null;
        try
        {
            key = CreateKey(protection, keyName);
            using var rsa = new RSACng(key);
            return rsa.Encrypt(plaintext, RSAEncryptionPadding.OaepSHA256);
        }
        catch
        {
            TryDelete(protection, keyName);
            throw;
        }
        finally { key?.Dispose(); }
    }

    public byte[] Decrypt(MachineSecretProtection protection, string keyName,
        ReadOnlySpan<byte> ciphertext)
    {
        using var key = CngKey.Open(keyName, Provider(protection), CngKeyOpenOptions.MachineKey);
        using var rsa = new RSACng(key);
        return rsa.Decrypt(ciphertext, RSAEncryptionPadding.OaepSHA256);
    }

    public void Delete(MachineSecretProtection protection, string keyName) =>
        TryDelete(protection, keyName);

    private static CngKey CreateKey(MachineSecretProtection protection, string keyName)
    {
        var parameters = new CngKeyCreationParameters
        {
            Provider = Provider(protection),
            KeyCreationOptions = CngKeyCreationOptions.MachineKey,
            KeyUsage = CngKeyUsages.Decryption,
            ExportPolicy = CngExportPolicies.None,
            UIPolicy = new CngUIPolicy(CngUIProtectionLevels.None),
        };
        parameters.Parameters.Add(new CngProperty("Length", BitConverter.GetBytes(2048),
            CngPropertyOptions.None));
        return CngKey.Create(CngAlgorithm.Rsa, keyName, parameters);
    }

    private static CngProvider Provider(MachineSecretProtection protection) => protection switch
    {
        MachineSecretProtection.Tpm => PlatformProvider,
        MachineSecretProtection.Software => SoftwareProvider,
        _ => throw new CryptographicException("The wrapped-secret provider is invalid."),
    };

    private static void TryDelete(MachineSecretProtection protection, string keyName)
    {
        try
        {
            using var stale = CngKey.Open(keyName, Provider(protection), CngKeyOpenOptions.MachineKey);
            stale.Delete();
        }
        catch { }
    }
}
