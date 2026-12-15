using System.Security.Cryptography;
using VaultDrop.Core.Broker;

namespace VaultDrop.Core.Tests.Broker;

public sealed class FallbackMachineSecretProtectorTests
{
    private sealed class RecordingCipher(bool failTpm, int tpmFailureHResult =
        unchecked((int)0x80090035)) : IMachineSecretCipher
    {
        public List<MachineSecretProtection> EncryptAttempts { get; } = [];
        public MachineSecretProtection? DecryptProtection { get; private set; }
        public MachineSecretProtection? DeleteProtection { get; private set; }

        public byte[] Encrypt(MachineSecretProtection protection, string keyName,
            ReadOnlySpan<byte> plaintext)
        {
            EncryptAttempts.Add(protection);
            if (failTpm && protection == MachineSecretProtection.Tpm)
                throw new CryptographicException(tpmFailureHResult);
            var result = new byte[256];
            plaintext.CopyTo(result);
            return result;
        }

        public byte[] Decrypt(MachineSecretProtection protection, string keyName,
            ReadOnlySpan<byte> ciphertext)
        {
            DecryptProtection = protection;
            return ciphertext[..64].ToArray();
        }

        public void Delete(MachineSecretProtection protection, string keyName) =>
            DeleteProtection = protection;
    }

    [Fact]
    public void Protect_WhenTpmIsUnavailable_FallsBackToTheSoftwareKsp()
    {
        var cipher = new RecordingCipher(failTpm: true);
        var protector = new FallbackMachineSecretProtector(cipher, "VaultDrop.Test");
        var plaintext = RandomNumberGenerator.GetBytes(64);

        var wrapped = protector.Protect(plaintext);
        var recovered = protector.Unprotect(wrapped);

        Assert.Equal([MachineSecretProtection.Tpm, MachineSecretProtection.Software],
            cipher.EncryptAttempts);
        Assert.Equal(MachineSecretProtection.Software, protector.LastProtection);
        Assert.Equal(MachineSecretProtection.Software, cipher.DecryptProtection);
        Assert.Equal(plaintext, recovered);
    }

    [Fact]
    public void Protect_WhenTpmWorks_DoesNotUseTheSoftwareKsp()
    {
        var cipher = new RecordingCipher(failTpm: false);
        var protector = new FallbackMachineSecretProtector(cipher, "VaultDrop.Test");

        var wrapped = protector.Protect(RandomNumberGenerator.GetBytes(64));
        protector.Unprotect(wrapped);

        Assert.Equal([MachineSecretProtection.Tpm], cipher.EncryptAttempts);
        Assert.Equal(MachineSecretProtection.Tpm, cipher.DecryptProtection);
    }

    [Fact]
    public void Protect_WhenTpmFailsUnexpectedly_DoesNotSilentlyDowngrade()
    {
        var cipher = new RecordingCipher(failTpm: true,
            tpmFailureHResult: unchecked((int)0x80090020));
        var protector = new FallbackMachineSecretProtector(cipher, "VaultDrop.Test");

        Assert.Throws<CryptographicException>(() =>
            protector.Protect(RandomNumberGenerator.GetBytes(64)));
        Assert.Equal([MachineSecretProtection.Tpm], cipher.EncryptAttempts);
        Assert.Null(protector.LastProtection);
    }

    [Fact]
    public void Unprotect_RejectsAnUnknownProviderBeforeCallingTheCipher()
    {
        var cipher = new RecordingCipher(failTpm: false);
        var protector = new FallbackMachineSecretProtector(cipher, "VaultDrop.Test");
        var wrapped = protector.Protect(RandomNumberGenerator.GetBytes(64));
        wrapped[6] = 0xff;

        Assert.Throws<CryptographicException>(() => protector.Unprotect(wrapped));
        Assert.Null(cipher.DecryptProtection);
    }

    [Fact]
    public void Delete_RemovesTheProviderKeyRecordedInTheEnvelope()
    {
        var cipher = new RecordingCipher(failTpm: true);
        var protector = new FallbackMachineSecretProtector(cipher, "VaultDrop.Test");
        var wrapped = protector.Protect(RandomNumberGenerator.GetBytes(64));

        protector.Delete(wrapped);

        Assert.Equal(MachineSecretProtection.Software, cipher.DeleteProtection);
    }

    [Fact]
    public void InspectProtection_ReportsTheProviderStoredInTheEnvelope()
    {
        var creatingCipher = new RecordingCipher(failTpm: true);
        var wrapped = new FallbackMachineSecretProtector(
            creatingCipher, "VaultDrop.Test").Protect(RandomNumberGenerator.GetBytes(64));
        var laterCipher = new RecordingCipher(failTpm: false);
        var laterProtector = new FallbackMachineSecretProtector(
            laterCipher, "VaultDrop.Test");

        var protection = laterProtector.InspectProtection(wrapped);

        Assert.Equal(MachineSecretProtection.Software, protection);
        Assert.Empty(laterCipher.EncryptAttempts);
        Assert.Null(laterCipher.DecryptProtection);
    }
}
