using System.Security.Cryptography;
using System.Text;
using VaultDrop.Core.Broker;
using VaultDrop.Core.Engine;

namespace VaultDrop.Core.Tests.Broker;

public sealed class BrokerCoordinatorTests
{
    private sealed class MemoryStore(BrokerSettings settings) : IBrokerSettingsStore
    {
        public BrokerSettings Settings { get; private set; } = settings;
        public int Saves { get; private set; }
        public int SaveAttempts { get; private set; }
        public bool FailSaves { get; set; }
        public int? FailOnSaveAttempt { get; set; }
        public BrokerSettings Load() => Settings;
        public void Save(BrokerSettings value)
        {
            SaveAttempts++;
            if (FailSaves || SaveAttempts == FailOnSaveAttempt)
                throw new IOException("simulated settings failure");
            Settings = value;
            Saves++;
        }
    }

    private sealed class MarkerProtector : ISecretProtector
    {
        public int UnprotectCalls { get; private set; }
        public int DeleteCalls { get; private set; }
        public byte[] Protect(ReadOnlySpan<byte> plaintext) => plaintext.ToArray().Select(b => (byte)(b ^ 0xA5)).ToArray();
        public byte[] Unprotect(ReadOnlySpan<byte> ciphertext)
        {
            UnprotectCalls++;
            return ciphertext.ToArray().Select(b => (byte)(b ^ 0xA5)).ToArray();
        }
        public void Delete(ReadOnlySpan<byte> ciphertext) => DeleteCalls++;
    }

    private sealed class RecordingVault : IBrokerVaultPlatform
    {
        public int CreateCalls { get; private set; }
        public int ResumeCreateCalls { get; private set; }
        public int UnlockCalls { get; private set; }
        public int RecoveryCalls { get; private set; }
        public int EnrolExistingCalls { get; private set; }
        public int VerifyExistingEnrolmentCalls { get; private set; }
        public int LockCalls { get; private set; }
        public int RemoveFailuresRemaining { get; set; }
        public string? VerificationProtectorIdOverride { get; set; }
        public Queue<string> EnrolProtectorIds { get; } = [];
        public List<string> RemovedProtectorIds { get; } = [];
        public List<string> EnrolSecrets { get; } = [];
        public List<string> VerificationSecrets { get; } = [];
        public char[]? LastSecret { get; private set; }
        public string? LastRecovery { get; private set; }
        public bool VaultExists { get; private set; }
        public bool DeviceSecretEnrolled { get; private set; }

        public Task<VaultStatus> GetStatusAsync(CancellationToken cancellationToken = default) =>
            Task.FromResult(new VaultStatus(
                VaultExists ? VaultState.Locked : VaultState.NoVault, null, null));

        public Task<PlatformCreateResult> CreateAsync(int sizeMb, ReadOnlyMemory<char> secret,
            IProgress<string>? progress = null, CancellationToken cancellationToken = default)
        {
            CreateCalls++;
            VaultExists = true;
            LastSecret = secret.ToArray();
            return Task.FromResult(new PlatformCreateResult(
                "111111-222222-333333-444444-555555-666666-777777-888888",
                "{11111111-1111-1111-1111-111111111111}"));
        }

        public Task<PlatformCreateResult> ResumeCreateAsync(ReadOnlyMemory<char> secret,
            CancellationToken cancellationToken = default)
        {
            if (!VaultExists) throw new InvalidOperationException("No provisioning vault exists.");
            ResumeCreateCalls++;
            LastSecret = secret.ToArray();
            return Task.FromResult(new PlatformCreateResult(
                "111111-222222-333333-444444-555555-666666-777777-888888",
                "{11111111-1111-1111-1111-111111111111}"));
        }

        public Task<string> EnrolExistingAsync(string recoveryPassword, ReadOnlyMemory<char> secret,
            CancellationToken cancellationToken = default)
        {
            EnrolExistingCalls++;
            LastRecovery = recoveryPassword;
            LastSecret = secret.ToArray();
            EnrolSecrets.Add(new string(secret.Span));
            DeviceSecretEnrolled = true;
            var protectorId = EnrolProtectorIds.Count > 0
                ? EnrolProtectorIds.Dequeue()
                : "{22222222-2222-2222-2222-222222222222}";
            VerificationProtectorIdOverride = protectorId;
            return Task.FromResult(protectorId);
        }

        public Task<string?> VerifyExistingEnrolmentAsync(string recoveryPassword,
            ReadOnlyMemory<char> secret, CancellationToken cancellationToken = default)
        {
            VerifyExistingEnrolmentCalls++;
            LastRecovery = recoveryPassword;
            LastSecret = secret.ToArray();
            VerificationSecrets.Add(new string(secret.Span));
            return DeviceSecretEnrolled
                ? Task.FromResult<string?>(VerificationProtectorIdOverride
                    ?? "{22222222-2222-2222-2222-222222222222}")
                : Task.FromException<string?>(new WrongPasswordException());
        }

        public Task UnlockAsync(ReadOnlyMemory<char> secret, CancellationToken cancellationToken = default)
        {
            UnlockCalls++;
            LastSecret = secret.ToArray();
            return Task.CompletedTask;
        }

        public Task UnlockWithRecoveryAsync(string recoveryPassword, CancellationToken cancellationToken = default)
        {
            RecoveryCalls++;
            LastRecovery = recoveryPassword;
            return Task.CompletedTask;
        }

        public Task LockAsync(CancellationToken cancellationToken = default)
        {
            LockCalls++;
            return Task.CompletedTask;
        }

        public Task RemoveDeviceProtectorAsync(string protectorId,
            CancellationToken cancellationToken = default)
        {
            RemovedProtectorIds.Add(protectorId);
            if (RemoveFailuresRemaining > 0)
            {
                RemoveFailuresRemaining--;
                throw new IOException("simulated protector-removal failure");
            }
            return Task.CompletedTask;
        }
    }

    [Fact]
    public async Task Create_GeneratesAndWrapsSecret_WithoutReturningOrPersistingPlaintext()
    {
        using var rsa = RSA.Create(2048);
        var settings = NewSettings(rsa);
        var store = new MemoryStore(settings);
        var protector = new MarkerProtector();
        var vault = new RecordingVault();
        var coordinator = new BrokerCoordinator(store, protector, vault);
        var challenge = coordinator.Begin(BrokerOperation.CreateVault);

        var result = await coordinator.CompleteCreateAsync(
            challenge.Id, Sign(rsa, challenge), 512);

        Assert.Equal(1, vault.CreateCalls);
        Assert.NotNull(vault.LastSecret);
        Assert.InRange(vault.LastSecret!.Length, 48, 128);
        Assert.Equal("111111-222222-333333-444444-555555-666666-777777-888888", result.RecoveryPassword);
        Assert.NotNull(store.Settings.WrappedSecretBase64);
        Assert.False(store.Settings.Provisioning);
        var savedJson = System.Text.Json.JsonSerializer.Serialize(store.Settings);
        Assert.DoesNotContain(new string(vault.LastSecret), savedJson, StringComparison.Ordinal);
        Assert.DoesNotContain(new string(vault.LastSecret), System.Text.Json.JsonSerializer.Serialize(result), StringComparison.Ordinal);
    }

    [Fact]
    public async Task Create_PersistsEncryptedRecoveryDeliveryAndReturnsItAfterRestart()
    {
        using var rsa = RSA.Create(2048);
        var store = new MemoryStore(NewSettings(rsa));
        var protector = new MarkerProtector();
        var vault = new RecordingVault();
        var firstProcess = new BrokerCoordinator(store, protector, vault);
        var firstChallenge = firstProcess.Begin(BrokerOperation.CreateVault);

        var first = await firstProcess.CompleteCreateAsync(
            firstChallenge.Id, Sign(rsa, firstChallenge), 512);

        Assert.NotNull(first.RecoveryDeliveryId);
        Assert.False(first.RecoveryAcknowledged);
        Assert.Equal(first.RecoveryDeliveryId, store.Settings.PendingRecoveryDeliveryId);
        Assert.NotNull(store.Settings.PendingRecoveryBase64);
        Assert.Null(store.Settings.AcknowledgedRecoveryDeliveryId);
        Assert.DoesNotContain(first.RecoveryPassword!,
            System.Text.Json.JsonSerializer.Serialize(store.Settings), StringComparison.Ordinal);

        var restarted = new BrokerCoordinator(store, protector, vault);
        var retryChallenge = restarted.Begin(BrokerOperation.CreateVault);
        var retried = await restarted.CompleteCreateAsync(
            retryChallenge.Id, Sign(rsa, retryChallenge), 512);

        Assert.Equal(first, retried);
        Assert.Equal(1, vault.CreateCalls);
        Assert.Equal(0, vault.ResumeCreateCalls);
    }

    [Fact]
    public async Task Create_PostPlatformSaveFailure_ResumesWithoutCreatingASecondVault()
    {
        using var rsa = RSA.Create(2048);
        var store = new MemoryStore(NewSettings(rsa)) { FailOnSaveAttempt = 2 };
        var protector = new MarkerProtector();
        var vault = new RecordingVault();
        var firstProcess = new BrokerCoordinator(store, protector, vault);
        var firstChallenge = firstProcess.Begin(BrokerOperation.CreateVault);

        await Assert.ThrowsAsync<IOException>(() => firstProcess.CompleteCreateAsync(
            firstChallenge.Id, Sign(rsa, firstChallenge), 512));

        Assert.True(store.Settings.Provisioning);
        Assert.NotNull(store.Settings.WrappedSecretBase64);
        Assert.Null(store.Settings.PendingRecoveryBase64);
        Assert.Equal(1, vault.CreateCalls);

        store.FailOnSaveAttempt = null;
        var restarted = new BrokerCoordinator(store, protector, vault);
        var retryChallenge = restarted.Begin(BrokerOperation.CreateVault);
        var recovered = await restarted.CompleteCreateAsync(
            retryChallenge.Id, Sign(rsa, retryChallenge), 512);

        Assert.Equal("111111-222222-333333-444444-555555-666666-777777-888888",
            recovered.RecoveryPassword);
        Assert.NotNull(recovered.RecoveryDeliveryId);
        Assert.Equal(1, vault.CreateCalls);
        Assert.Equal(1, vault.ResumeCreateCalls);
        Assert.False(store.Settings.Provisioning);
    }

    [Fact]
    public async Task RecoveryDelivery_IsClearedOnlyAfterSignedMatchingAcknowledgement()
    {
        using var rsa = RSA.Create(2048);
        var store = new MemoryStore(NewSettings(rsa));
        var protector = new MarkerProtector();
        var vault = new RecordingVault();
        var coordinator = new BrokerCoordinator(store, protector, vault);
        var createChallenge = coordinator.Begin(BrokerOperation.CreateVault);
        var created = await coordinator.CompleteCreateAsync(
            createChallenge.Id, Sign(rsa, createChallenge), 512);

        var invalidChallenge = coordinator.Begin(BrokerOperation.AcknowledgeRecovery);
        await Assert.ThrowsAsync<BrokerSecurityException>(() =>
            coordinator.CompleteRecoveryAcknowledgementAsync(invalidChallenge.Id,
                new byte[256], created.RecoveryDeliveryId!));
        Assert.NotNull(store.Settings.PendingRecoveryBase64);

        var mismatchChallenge = coordinator.Begin(BrokerOperation.AcknowledgeRecovery);
        await Assert.ThrowsAsync<BrokerProtocolException>(() =>
            coordinator.CompleteRecoveryAcknowledgementAsync(mismatchChallenge.Id,
                Sign(rsa, mismatchChallenge), Guid.NewGuid().ToString("N")));
        Assert.NotNull(store.Settings.PendingRecoveryBase64);

        var acknowledge = coordinator.Begin(BrokerOperation.AcknowledgeRecovery);
        await coordinator.CompleteRecoveryAcknowledgementAsync(acknowledge.Id,
            Sign(rsa, acknowledge), created.RecoveryDeliveryId!);

        Assert.Null(store.Settings.PendingRecoveryBase64);
        Assert.Null(store.Settings.PendingRecoveryDeliveryId);
        Assert.Equal(created.RecoveryDeliveryId, store.Settings.AcknowledgedRecoveryDeliveryId);

        var restarted = new BrokerCoordinator(store, protector, vault);
        var repeatedAck = restarted.Begin(BrokerOperation.AcknowledgeRecovery);
        await restarted.CompleteRecoveryAcknowledgementAsync(repeatedAck.Id,
            Sign(rsa, repeatedAck), created.RecoveryDeliveryId!);
        var completedRetry = restarted.Begin(BrokerOperation.CreateVault);
        var completion = await restarted.CompleteCreateAsync(completedRetry.Id,
            Sign(rsa, completedRetry), 512);
        Assert.True(completion.RecoveryAcknowledged);
        Assert.Null(completion.RecoveryPassword);
        Assert.Equal(1, vault.CreateCalls);
    }

    [Fact]
    public async Task RecoveryDelivery_RejectsOfflineBlobOrIdentifierSubstitution()
    {
        using var rsa = RSA.Create(2048);
        var store = new MemoryStore(NewSettings(rsa));
        var protector = new MarkerProtector();
        var vault = new RecordingVault();
        var coordinator = new BrokerCoordinator(store, protector, vault);
        var createChallenge = coordinator.Begin(BrokerOperation.CreateVault);
        _ = await coordinator.CompleteCreateAsync(
            createChallenge.Id, Sign(rsa, createChallenge), 512);

        var legitimate = store.Settings;
        store.Save(legitimate with
        {
            PendingRecoveryBase64 = legitimate.WrappedSecretBase64,
        });
        var swappedBlobChallenge = coordinator.Begin(BrokerOperation.CreateVault);
        var blobRejected = await Assert.ThrowsAsync<BrokerProtocolException>(() =>
            coordinator.CompleteCreateAsync(swappedBlobChallenge.Id,
                Sign(rsa, swappedBlobChallenge), 512));
        Assert.Equal(BrokerErrorCodes.NotConfigured, blobRejected.Code);

        store.Save(legitimate with
        {
            PendingRecoveryDeliveryId = Guid.NewGuid().ToString("N"),
        });
        var swappedIdChallenge = coordinator.Begin(BrokerOperation.CreateVault);
        var idRejected = await Assert.ThrowsAsync<BrokerProtocolException>(() =>
            coordinator.CompleteCreateAsync(swappedIdChallenge.Id,
                Sign(rsa, swappedIdChallenge), 512));
        Assert.Equal(BrokerErrorCodes.NotConfigured, idRejected.Code);
        Assert.Equal(1, vault.CreateCalls);
    }

    [Fact]
    public async Task InvalidSignature_BurnsChallengeWithoutUnwrappingOrUnlocking()
    {
        using var rsa = RSA.Create(2048);
        var store = ReadyStore(rsa, "wrapped");
        var protector = new MarkerProtector();
        var vault = new RecordingVault();
        var coordinator = new BrokerCoordinator(store, protector, vault);
        var challenge = coordinator.Begin(BrokerOperation.UnlockVault);

        var rejected = await Assert.ThrowsAsync<BrokerSecurityException>(() =>
            coordinator.CompleteUnlockAsync(challenge.Id, new byte[256]));

        Assert.Equal(BrokerErrorCodes.InvalidSignature, rejected.Code);
        Assert.Equal(0, protector.UnprotectCalls);
        Assert.Equal(0, vault.UnlockCalls);
        await Assert.ThrowsAsync<BrokerSecurityException>(() =>
            coordinator.CompleteUnlockAsync(challenge.Id, Sign(rsa, challenge)));
    }

    [Fact]
    public async Task ValidUnlock_UnwrapsOnlyAfterHelloAndReturnsNoSecret()
    {
        using var rsa = RSA.Create(2048);
        var plaintext = Encoding.ASCII.GetBytes("A1".PadRight(64, 'B'));
        var protector = new MarkerProtector();
        var settings = NewSettings(rsa);
        var payload = BrokerSecretPayload.Create(plaintext, settings);
        var wrapped = Convert.ToBase64String(protector.Protect(payload));
        CryptographicOperations.ZeroMemory(payload);
        var store = new MemoryStore(settings with
        {
            WrappedSecretBase64 = wrapped,
            Provisioning = false,
        });
        var vault = new RecordingVault();
        var coordinator = new BrokerCoordinator(store, protector, vault);
        var challenge = coordinator.Begin(BrokerOperation.UnlockVault);

        await coordinator.CompleteUnlockAsync(challenge.Id, Sign(rsa, challenge));

        Assert.Equal(1, protector.UnprotectCalls);
        Assert.Equal(1, vault.UnlockCalls);
        Assert.Equal(Encoding.ASCII.GetString(plaintext), new string(vault.LastSecret!));
    }

    [Fact]
    public async Task Unlock_RejectsAValidSignatureWhenTheStoredHelloKeyWasReplacedOffline()
    {
        using var enrolledRsa = RSA.Create(2048);
        using var attackerRsa = RSA.Create(2048);
        var store = new MemoryStore(NewSettings(enrolledRsa));
        var protector = new MarkerProtector();
        var vault = new RecordingVault();
        var coordinator = new BrokerCoordinator(store, protector, vault);
        var createChallenge = coordinator.Begin(BrokerOperation.CreateVault);
        await coordinator.CompleteCreateAsync(createChallenge.Id, Sign(enrolledRsa, createChallenge), 512);

        store.Save(store.Settings with
        {
            HelloPublicKeyBase64 = Convert.ToBase64String(
                HelloSignatureVerifierTests.ToBCryptPublicBlob(attackerRsa.ExportParameters(false))),
        });
        var unlockChallenge = coordinator.Begin(BrokerOperation.UnlockVault);

        var rejected = await Assert.ThrowsAsync<BrokerProtocolException>(() =>
            coordinator.CompleteUnlockAsync(unlockChallenge.Id, Sign(attackerRsa, unlockChallenge)));

        Assert.Equal(BrokerErrorCodes.NotConfigured, rejected.Code);
        Assert.Equal(0, vault.UnlockCalls);
    }

    [Fact]
    public void WrappedSecret_BindsProtectorIdsAndProvisioningState()
    {
        using var rsa = RSA.Create(2048);
        var settings = NewSettings(rsa) with
        {
            DeviceProtectorId = "{11111111-1111-1111-1111-111111111111}",
            RetiredDeviceProtectorId = "{22222222-2222-2222-2222-222222222222}",
            Provisioning = true,
        };
        var secret = Encoding.ASCII.GetBytes(new string('A', 64));
        var payload = BrokerSecretPayload.Create(secret, settings);
        try
        {
            Assert.Throws<CryptographicException>(() => BrokerSecretPayload.Open(payload,
                settings with { DeviceProtectorId = "{33333333-3333-3333-3333-333333333333}" }));
            Assert.Throws<CryptographicException>(() => BrokerSecretPayload.Open(payload,
                settings with { RetiredDeviceProtectorId = null }));
            Assert.Throws<CryptographicException>(() => BrokerSecretPayload.Open(payload,
                settings with { Provisioning = false }));
        }
        finally
        {
            CryptographicOperations.ZeroMemory(secret);
            CryptographicOperations.ZeroMemory(payload);
        }
    }

    [Fact]
    public void WrappedSecret_RejectsLegacyBindingVersion()
    {
        using var rsa = RSA.Create(2048);
        var settings = NewSettings(rsa);
        var secret = Encoding.ASCII.GetBytes(new string('A', 64));
        var payload = BrokerSecretPayload.Create(secret, settings);
        try
        {
            "VDBND2"u8.CopyTo(payload);

            Assert.Throws<CryptographicException>(() =>
                BrokerSecretPayload.Open(payload, settings));
        }
        finally
        {
            CryptographicOperations.ZeroMemory(secret);
            CryptographicOperations.ZeroMemory(payload);
        }
    }

    [Fact]
    public async Task Unlock_RejectsOfflineRetiredProtectorTamperingBeforeRemoval()
    {
        using var rsa = RSA.Create(2048);
        var settings = NewSettings(rsa) with
        {
            DeviceProtectorId = "{11111111-1111-1111-1111-111111111111}",
        };
        var protector = new MarkerProtector();
        var secret = Encoding.ASCII.GetBytes(new string('B', 64));
        var payload = BrokerSecretPayload.Create(secret, settings);
        settings = settings with
        {
            WrappedSecretBase64 = Convert.ToBase64String(protector.Protect(payload)),
            RetiredDeviceProtectorId = "{99999999-9999-9999-9999-999999999999}",
        };
        CryptographicOperations.ZeroMemory(secret);
        CryptographicOperations.ZeroMemory(payload);
        var store = new MemoryStore(settings);
        var vault = new RecordingVault();
        var coordinator = new BrokerCoordinator(store, protector, vault);
        var challenge = coordinator.Begin(BrokerOperation.UnlockVault);

        var rejected = await Assert.ThrowsAsync<BrokerProtocolException>(() =>
            coordinator.CompleteUnlockAsync(challenge.Id, Sign(rsa, challenge)));

        Assert.Equal(BrokerErrorCodes.NotConfigured, rejected.Code);
        Assert.Equal(0, vault.UnlockCalls);
        Assert.Empty(vault.RemovedProtectorIds);
    }

    [Theory]
    [InlineData("111111-222222-333333-444444-555555-666666-777777-888888", true)]
    [InlineData("111111 222222 333333 444444 555555 666666 777777 888888", true)]
    [InlineData("111111-222222", false)]
    [InlineData("111111-222222-333333-444444-555555-666666-777777-ABCDEF", false)]
    public async Task RecoveryUnlock_ValidatesAndNormalisesInput(string input, bool valid)
    {
        using var rsa = RSA.Create(2048);
        var vault = new RecordingVault();
        var coordinator = new BrokerCoordinator(ReadyStore(rsa, "wrapped"), new MarkerProtector(), vault);

        if (!valid)
        {
            await Assert.ThrowsAsync<BrokerProtocolException>(() => coordinator.UnlockWithRecoveryAsync(input));
            Assert.Equal(0, vault.RecoveryCalls);
            return;
        }

        await coordinator.UnlockWithRecoveryAsync(input);
        Assert.Equal("111111-222222-333333-444444-555555-666666-777777-888888", vault.LastRecovery);
    }

    [Fact]
    public async Task RecoveryReenrol_RequiresRecoveryAndProofOfTheNewHelloKey()
    {
        using var oldRsa = RSA.Create(2048);
        using var newRsa = RSA.Create(2048);
        var store = ReadyStore(oldRsa, Convert.ToBase64String([1, 2, 3]));
        store.Save(store.Settings with
        {
            DeviceProtectorId = "{33333333-3333-3333-3333-333333333333}",
        });
        var vault = new RecordingVault();
        var protector = new MarkerProtector();
        var coordinator = new BrokerCoordinator(store, protector, vault);
        var challenge = coordinator.Begin(BrokerOperation.ReenrolWindowsHello);
        var newPublicKey = HelloSignatureVerifierTests.ToBCryptPublicBlob(newRsa.ExportParameters(false));
        var signature = Sign(newRsa, challenge);

        await coordinator.CompleteRecoveryReenrolAsync(challenge.Id, signature, newPublicKey,
            "111111-222222-333333-444444-555555-666666-777777-888888");

        Assert.Equal(1, vault.EnrolExistingCalls);
        Assert.Equal(1, vault.UnlockCalls);
        Assert.StartsWith("VDEK1:", new string(vault.LastSecret!), StringComparison.Ordinal);
        Assert.Equal(70, vault.LastSecret!.Length);
        Assert.Equal(Convert.ToBase64String(newPublicKey), store.Settings.HelloPublicKeyBase64);
        Assert.Equal("{22222222-2222-2222-2222-222222222222}", store.Settings.DeviceProtectorId);
        Assert.Contains("{33333333-3333-3333-3333-333333333333}", vault.RemovedProtectorIds);
        Assert.Null(store.Settings.RetiredDeviceProtectorId);
        Assert.NotNull(store.Settings.WrappedSecretBase64);
        Assert.False(store.Settings.Provisioning);
        Assert.Equal(3, protector.DeleteCalls);
    }

    [Fact]
    public async Task RecoveryReenrol_RetriesFailedProtectorRetirementOnTheNextHelloUnlock()
    {
        const string oldProtectorId = "{33333333-3333-3333-3333-333333333333}";
        using var oldRsa = RSA.Create(2048);
        using var newRsa = RSA.Create(2048);
        var store = ReadyStore(oldRsa, Convert.ToBase64String([1, 2, 3]));
        store.Save(store.Settings with { DeviceProtectorId = oldProtectorId });
        var vault = new RecordingVault { RemoveFailuresRemaining = 1 };
        var coordinator = new BrokerCoordinator(store, new MarkerProtector(), vault);
        var newPublicKey = HelloSignatureVerifierTests.ToBCryptPublicBlob(
            newRsa.ExportParameters(false));
        var recoveryChallenge = coordinator.Begin(BrokerOperation.ReenrolWindowsHello);

        await coordinator.CompleteRecoveryReenrolAsync(recoveryChallenge.Id,
            Sign(newRsa, recoveryChallenge), newPublicKey,
            "111111-222222-333333-444444-555555-666666-777777-888888");

        Assert.Equal(oldProtectorId, store.Settings.RetiredDeviceProtectorId);
        Assert.Single(vault.RemovedProtectorIds);

        var firstUnlock = coordinator.Begin(BrokerOperation.UnlockVault);
        await coordinator.CompleteUnlockAsync(firstUnlock.Id, Sign(newRsa, firstUnlock));

        Assert.Null(store.Settings.RetiredDeviceProtectorId);
        Assert.Equal(2, vault.RemovedProtectorIds.Count);
        Assert.All(vault.RemovedProtectorIds, id => Assert.Equal(oldProtectorId, id));

        var secondUnlock = coordinator.Begin(BrokerOperation.UnlockVault);
        await coordinator.CompleteUnlockAsync(secondUnlock.Id, Sign(newRsa, secondUnlock));
        Assert.Equal(2, vault.RemovedProtectorIds.Count);
    }

    [Fact]
    public async Task RecoveryReenrol_DoesNotAddAnotherProtectorWhileAnEarlierRetirementStillFails()
    {
        const string oldestProtectorId = "{33333333-3333-3333-3333-333333333333}";
        using var originalHello = RSA.Create(2048);
        using var firstReplacementHello = RSA.Create(2048);
        using var secondReplacementHello = RSA.Create(2048);
        var store = ReadyStore(originalHello, Convert.ToBase64String([1, 2, 3]));
        store.Save(store.Settings with { DeviceProtectorId = oldestProtectorId });
        var vault = new RecordingVault { RemoveFailuresRemaining = 1 };
        var coordinator = new BrokerCoordinator(store, new MarkerProtector(), vault);
        const string recovery =
            "111111-222222-333333-444444-555555-666666-777777-888888";
        var firstPublicKey = HelloSignatureVerifierTests.ToBCryptPublicBlob(
            firstReplacementHello.ExportParameters(false));
        var first = coordinator.Begin(BrokerOperation.ReenrolWindowsHello);
        await coordinator.CompleteRecoveryReenrolAsync(first.Id,
            Sign(firstReplacementHello, first), firstPublicKey, recovery);
        Assert.Equal(oldestProtectorId, store.Settings.RetiredDeviceProtectorId);

        vault.RemoveFailuresRemaining = 1;
        var secondPublicKey = HelloSignatureVerifierTests.ToBCryptPublicBlob(
            secondReplacementHello.ExportParameters(false));
        var second = coordinator.Begin(BrokerOperation.ReenrolWindowsHello);

        await Assert.ThrowsAsync<IOException>(() => coordinator.CompleteRecoveryReenrolAsync(
            second.Id, Sign(secondReplacementHello, second), secondPublicKey, recovery));

        Assert.Equal(1, vault.EnrolExistingCalls);
        Assert.Equal([oldestProtectorId, oldestProtectorId], vault.RemovedProtectorIds);
        Assert.Equal(oldestProtectorId, store.Settings.RetiredDeviceProtectorId);
        Assert.Equal(Convert.ToBase64String(firstPublicKey), store.Settings.HelloPublicKeyBase64);
        Assert.Null(store.Settings.PendingReenrolSecretBase64);
    }

    [Fact]
    public async Task RecoveryReenrol_ClearsAnEarlierRetirementBeforeStartingAnotherRotation()
    {
        const string oldestProtectorId = "{33333333-3333-3333-3333-333333333333}";
        const string firstProtectorId = "{22222222-2222-2222-2222-222222222222}";
        const string secondProtectorId = "{44444444-4444-4444-4444-444444444444}";
        using var originalHello = RSA.Create(2048);
        using var firstReplacementHello = RSA.Create(2048);
        using var secondReplacementHello = RSA.Create(2048);
        var store = ReadyStore(originalHello, Convert.ToBase64String([1, 2, 3]));
        store.Save(store.Settings with { DeviceProtectorId = oldestProtectorId });
        var vault = new RecordingVault { RemoveFailuresRemaining = 1 };
        vault.EnrolProtectorIds.Enqueue(firstProtectorId);
        vault.EnrolProtectorIds.Enqueue(secondProtectorId);
        var coordinator = new BrokerCoordinator(store, new MarkerProtector(), vault);
        const string recovery =
            "111111-222222-333333-444444-555555-666666-777777-888888";
        var firstPublicKey = HelloSignatureVerifierTests.ToBCryptPublicBlob(
            firstReplacementHello.ExportParameters(false));
        var first = coordinator.Begin(BrokerOperation.ReenrolWindowsHello);
        await coordinator.CompleteRecoveryReenrolAsync(first.Id,
            Sign(firstReplacementHello, first), firstPublicKey, recovery);
        Assert.Equal(oldestProtectorId, store.Settings.RetiredDeviceProtectorId);

        var secondPublicKey = HelloSignatureVerifierTests.ToBCryptPublicBlob(
            secondReplacementHello.ExportParameters(false));
        var second = coordinator.Begin(BrokerOperation.ReenrolWindowsHello);
        await coordinator.CompleteRecoveryReenrolAsync(second.Id,
            Sign(secondReplacementHello, second), secondPublicKey, recovery);

        Assert.Equal(2, vault.EnrolExistingCalls);
        Assert.Equal([oldestProtectorId, oldestProtectorId, firstProtectorId],
            vault.RemovedProtectorIds);
        Assert.Equal(secondProtectorId, store.Settings.DeviceProtectorId);
        Assert.Null(store.Settings.RetiredDeviceProtectorId);
        Assert.Equal(Convert.ToBase64String(secondPublicKey), store.Settings.HelloPublicKeyBase64);
    }

    [Theory]
    [InlineData("{99999999-9999-9999-9999-999999999999}")]
    [InlineData("not-a-protector-id")]
    public async Task RecoveryReenrol_ExistingRetirementRejectsWrongOrInvalidCurrentProtectorProof(
        string verifiedProtectorId)
    {
        const string oldestProtectorId = "{33333333-3333-3333-3333-333333333333}";
        using var originalHello = RSA.Create(2048);
        using var firstReplacementHello = RSA.Create(2048);
        using var secondReplacementHello = RSA.Create(2048);
        var store = ReadyStore(originalHello, Convert.ToBase64String([1, 2, 3]));
        store.Save(store.Settings with { DeviceProtectorId = oldestProtectorId });
        var vault = new RecordingVault { RemoveFailuresRemaining = 1 };
        var coordinator = new BrokerCoordinator(store, new MarkerProtector(), vault);
        const string recovery =
            "111111-222222-333333-444444-555555-666666-777777-888888";
        var firstPublicKey = HelloSignatureVerifierTests.ToBCryptPublicBlob(
            firstReplacementHello.ExportParameters(false));
        var first = coordinator.Begin(BrokerOperation.ReenrolWindowsHello);
        await coordinator.CompleteRecoveryReenrolAsync(first.Id,
            Sign(firstReplacementHello, first), firstPublicKey, recovery);
        Assert.Equal(oldestProtectorId, store.Settings.RetiredDeviceProtectorId);

        vault.VerificationProtectorIdOverride = verifiedProtectorId;
        var secondPublicKey = HelloSignatureVerifierTests.ToBCryptPublicBlob(
            secondReplacementHello.ExportParameters(false));
        var second = coordinator.Begin(BrokerOperation.ReenrolWindowsHello);

        await Assert.ThrowsAsync<VaultOperationException>(() =>
            coordinator.CompleteRecoveryReenrolAsync(
                second.Id, Sign(secondReplacementHello, second), secondPublicKey, recovery));

        Assert.Equal(1, vault.EnrolExistingCalls);
        Assert.Equal([oldestProtectorId], vault.RemovedProtectorIds);
        Assert.Equal(1, vault.UnlockCalls);
        Assert.Equal(oldestProtectorId, store.Settings.RetiredDeviceProtectorId);
        Assert.Equal(Convert.ToBase64String(firstPublicKey), store.Settings.HelloPublicKeyBase64);
        Assert.Null(store.Settings.PendingReenrolSecretBase64);
    }

    [Fact]
    public async Task RecoveryReenrol_DoesNotSwapKeyWhenNewKeyProofIsInvalid()
    {
        using var oldRsa = RSA.Create(2048);
        using var attackerRsa = RSA.Create(2048);
        var store = ReadyStore(oldRsa, "wrapped");
        var originalKey = store.Settings.HelloPublicKeyBase64;
        var vault = new RecordingVault();
        var protector = new MarkerProtector();
        var coordinator = new BrokerCoordinator(store, protector, vault);
        var challenge = coordinator.Begin(BrokerOperation.ReenrolWindowsHello);
        var claimedKey = HelloSignatureVerifierTests.ToBCryptPublicBlob(oldRsa.ExportParameters(false));

        var ex = await Assert.ThrowsAsync<BrokerSecurityException>(() =>
            coordinator.CompleteRecoveryReenrolAsync(challenge.Id, Sign(attackerRsa, challenge), claimedKey,
                "111111-222222-333333-444444-555555-666666-777777-888888"));

        Assert.Equal(BrokerErrorCodes.InvalidSignature, ex.Code);
        Assert.Equal(0, vault.EnrolExistingCalls);
        Assert.Equal(originalKey, store.Settings.HelloPublicKeyBase64);
    }

    [Fact]
    public async Task RecoveryReenrol_LocksAgainIfTheNewKeyCannotBePersisted()
    {
        using var oldRsa = RSA.Create(2048);
        using var newRsa = RSA.Create(2048);
        var store = ReadyStore(oldRsa, "wrapped");
        var vault = new RecordingVault();
        var protector = new MarkerProtector();
        var coordinator = new BrokerCoordinator(store, protector, vault);
        var challenge = coordinator.Begin(BrokerOperation.ReenrolWindowsHello);
        var newPublicKey = HelloSignatureVerifierTests.ToBCryptPublicBlob(newRsa.ExportParameters(false));
        store.FailSaves = true;

        await Assert.ThrowsAsync<IOException>(() => coordinator.CompleteRecoveryReenrolAsync(
            challenge.Id, Sign(newRsa, challenge), newPublicKey,
            "111111-222222-333333-444444-555555-666666-777777-888888"));

        Assert.Equal(0, vault.EnrolExistingCalls);
        Assert.Equal(0, vault.LockCalls);
        Assert.Equal(1, protector.DeleteCalls);
    }

    [Fact]
    public async Task RecoveryReenrol_FinalSaveFailure_ReusesDurablyPendingExternalKeyOnRetry()
    {
        using var oldRsa = RSA.Create(2048);
        using var newRsa = RSA.Create(2048);
        var store = ReadyStore(oldRsa, "wrapped");
        var originalHello = store.Settings.HelloPublicKeyBase64;
        var vault = new RecordingVault();
        var protector = new MarkerProtector();
        var coordinator = new BrokerCoordinator(store, protector, vault);
        var newPublicKey = HelloSignatureVerifierTests.ToBCryptPublicBlob(
            newRsa.ExportParameters(false));
        store.FailOnSaveAttempt = store.SaveAttempts + 2;
        var first = coordinator.Begin(BrokerOperation.ReenrolWindowsHello);

        await Assert.ThrowsAsync<IOException>(() => coordinator.CompleteRecoveryReenrolAsync(
            first.Id, Sign(newRsa, first), newPublicKey,
            "111111-222222-333333-444444-555555-666666-777777-888888"));

        Assert.Equal(1, vault.EnrolExistingCalls);
        var firstSecret = Assert.Single(vault.EnrolSecrets);
        Assert.StartsWith("VDEK1:", firstSecret, StringComparison.Ordinal);
        Assert.Equal(originalHello, store.Settings.HelloPublicKeyBase64);
        Assert.NotNull(store.Settings.PendingReenrolSecretBase64);
        Assert.NotNull(store.Settings.PendingReenrolHelloPublicKeyBase64);
        Assert.Equal(1, vault.LockCalls);

        store.FailOnSaveAttempt = null;
        var restarted = new BrokerCoordinator(store, protector, vault);
        var retry = restarted.Begin(BrokerOperation.ReenrolWindowsHello);
        await restarted.CompleteRecoveryReenrolAsync(
            retry.Id, Sign(newRsa, retry), newPublicKey,
            "111111-222222-333333-444444-555555-666666-777777-888888");

        Assert.Equal(2, vault.EnrolExistingCalls);
        Assert.Single(vault.EnrolSecrets.Distinct(StringComparer.Ordinal));
        Assert.Contains(firstSecret, vault.VerificationSecrets);
        Assert.Null(store.Settings.PendingReenrolSecretBase64);
        Assert.Null(store.Settings.PendingReenrolHelloPublicKeyBase64);
        Assert.Equal(Convert.ToBase64String(newPublicKey), store.Settings.HelloPublicKeyBase64);
        Assert.False(store.Settings.Provisioning);
    }

    [Fact]
    public async Task RecoveryReenrol_LostSuccessResponse_VerifiesCommittedKeyWithoutAddingAnother()
    {
        using var oldRsa = RSA.Create(2048);
        using var newRsa = RSA.Create(2048);
        var store = ReadyStore(oldRsa, "wrapped");
        var vault = new RecordingVault();
        var coordinator = new BrokerCoordinator(store, new MarkerProtector(), vault);
        var newPublicKey = HelloSignatureVerifierTests.ToBCryptPublicBlob(
            newRsa.ExportParameters(false));
        const string recovery =
            "111111-222222-333333-444444-555555-666666-777777-888888";
        var first = coordinator.Begin(BrokerOperation.ReenrolWindowsHello);

        await coordinator.CompleteRecoveryReenrolAsync(
            first.Id, Sign(newRsa, first), newPublicKey, recovery);
        var committedSecret = Assert.Single(vault.EnrolSecrets);

        var retry = coordinator.Begin(BrokerOperation.ReenrolWindowsHello);
        await coordinator.CompleteRecoveryReenrolAsync(
            retry.Id, Sign(newRsa, retry), newPublicKey, recovery);

        Assert.Equal(1, vault.EnrolExistingCalls);
        Assert.Contains(committedSecret, vault.VerificationSecrets);
        Assert.Equal(Convert.ToBase64String(newPublicKey), store.Settings.HelloPublicKeyBase64);
    }

    [Theory]
    [InlineData("{99999999-9999-9999-9999-999999999999}")]
    [InlineData("not-a-protector-id")]
    public async Task RecoveryReenrol_LostSuccessResponse_RejectsWrongOrInvalidVerifiedProtectorId(
        string verifiedProtectorId)
    {
        using var oldRsa = RSA.Create(2048);
        using var newRsa = RSA.Create(2048);
        var store = ReadyStore(oldRsa, "wrapped");
        var vault = new RecordingVault();
        var coordinator = new BrokerCoordinator(store, new MarkerProtector(), vault);
        var newPublicKey = HelloSignatureVerifierTests.ToBCryptPublicBlob(
            newRsa.ExportParameters(false));
        const string recovery =
            "111111-222222-333333-444444-555555-666666-777777-888888";
        var first = coordinator.Begin(BrokerOperation.ReenrolWindowsHello);
        await coordinator.CompleteRecoveryReenrolAsync(
            first.Id, Sign(newRsa, first), newPublicKey, recovery);
        vault.VerificationProtectorIdOverride = verifiedProtectorId;
        var retry = coordinator.Begin(BrokerOperation.ReenrolWindowsHello);

        await Assert.ThrowsAsync<VaultOperationException>(() =>
            coordinator.CompleteRecoveryReenrolAsync(
                retry.Id, Sign(newRsa, retry), newPublicKey, recovery));

        Assert.Equal(1, vault.EnrolExistingCalls);
        Assert.Equal(2, vault.VerifyExistingEnrolmentCalls);
        Assert.Equal(1, vault.UnlockCalls);
        Assert.Equal("{22222222-2222-2222-2222-222222222222}",
            store.Settings.DeviceProtectorId);
    }

    [Fact]
    public async Task EnrolExisting_RequiresHelloAndRecoveryThenAddsThisDeviceProtector()
    {
        using var rsa = RSA.Create(2048);
        var store = new MemoryStore(NewSettings(rsa));
        var vault = new RecordingVault();
        var coordinator = new BrokerCoordinator(store, new MarkerProtector(), vault);
        var challenge = coordinator.Begin(BrokerOperation.EnrolExistingVault);

        await coordinator.CompleteEnrolExistingAsync(challenge.Id, Sign(rsa, challenge),
            "111111 222222 333333 444444 555555 666666 777777 888888");

        Assert.Equal(1, vault.EnrolExistingCalls);
        Assert.Equal("111111-222222-333333-444444-555555-666666-777777-888888", vault.LastRecovery);
        Assert.NotNull(vault.LastSecret);
        Assert.StartsWith("VDEK1:", new string(vault.LastSecret!), StringComparison.Ordinal);
        Assert.Equal(70, vault.LastSecret!.Length);
        Assert.NotNull(store.Settings.WrappedSecretBase64);
        Assert.Equal("{22222222-2222-2222-2222-222222222222}", store.Settings.DeviceProtectorId);
        Assert.False(store.Settings.Provisioning);
    }

    [Fact]
    public async Task EnrolExisting_ReadyRetryProvesRecoveryAndStoredSecretWithoutAddingAProtector()
    {
        using var rsa = RSA.Create(2048);
        var store = new MemoryStore(NewSettings(rsa));
        var vault = new RecordingVault();
        var coordinator = new BrokerCoordinator(store, new MarkerProtector(), vault);
        var first = coordinator.Begin(BrokerOperation.EnrolExistingVault);
        const string recovery =
            "111111-222222-333333-444444-555555-666666-777777-888888";

        await coordinator.CompleteEnrolExistingAsync(
            first.Id, Sign(rsa, first), recovery);
        var enrolledSecret = vault.LastSecret!.ToArray();
        var retry = coordinator.Begin(BrokerOperation.EnrolExistingVault);

        await coordinator.CompleteEnrolExistingAsync(
            retry.Id, Sign(rsa, retry), recovery);

        Assert.Equal(1, vault.EnrolExistingCalls);
        Assert.Equal(2, vault.VerifyExistingEnrolmentCalls);
        Assert.Equal(recovery, vault.LastRecovery);
        Assert.Equal(enrolledSecret, vault.LastSecret);
        Assert.False(store.Settings.Provisioning);
    }

    [Fact]
    public async Task EnrolExisting_PostAddSaveFailureProvesTheExistingSecretWithoutAddingAnotherProtector()
    {
        using var rsa = RSA.Create(2048);
        var store = new MemoryStore(NewSettings(rsa)) { FailOnSaveAttempt = 2 };
        var vault = new RecordingVault();
        var coordinator = new BrokerCoordinator(store, new MarkerProtector(), vault);
        var first = coordinator.Begin(BrokerOperation.EnrolExistingVault);
        const string recovery =
            "111111-222222-333333-444444-555555-666666-777777-888888";

        await Assert.ThrowsAsync<IOException>(() => coordinator.CompleteEnrolExistingAsync(
            first.Id, Sign(rsa, first), recovery));
        Assert.True(store.Settings.Provisioning);
        Assert.Equal(1, vault.EnrolExistingCalls);

        store.FailOnSaveAttempt = null;
        var restarted = new BrokerCoordinator(store, new MarkerProtector(), vault);
        var retry = restarted.Begin(BrokerOperation.EnrolExistingVault);

        await restarted.CompleteEnrolExistingAsync(
            retry.Id, Sign(rsa, retry), recovery);

        Assert.Equal(2, vault.EnrolExistingCalls);
        Assert.Single(vault.EnrolSecrets.Distinct(StringComparer.Ordinal));
        Assert.Equal(2, vault.VerifyExistingEnrolmentCalls);
        Assert.False(store.Settings.Provisioning);
        Assert.Equal("{22222222-2222-2222-2222-222222222222}",
            store.Settings.DeviceProtectorId);
    }

    [Fact]
    public async Task EnrolExisting_InvalidHelloDoesNotTryTheRecoveryKey()
    {
        using var rsa = RSA.Create(2048);
        var store = new MemoryStore(NewSettings(rsa));
        var vault = new RecordingVault();
        var coordinator = new BrokerCoordinator(store, new MarkerProtector(), vault);
        var challenge = coordinator.Begin(BrokerOperation.EnrolExistingVault);

        await Assert.ThrowsAsync<BrokerSecurityException>(() =>
            coordinator.CompleteEnrolExistingAsync(challenge.Id, new byte[256],
                "111111-222222-333333-444444-555555-666666-777777-888888"));

        Assert.Equal(0, vault.EnrolExistingCalls);
        Assert.Null(store.Settings.WrappedSecretBase64);
    }

    private static BrokerSettings NewSettings(RSA rsa) => new()
    {
        Version = 1,
        OwnerSid = "S-1-5-21-1000-1001-1002-1003",
        VhdPath = @"C:\Users\Example\Documents\VaultDrop.vhdx",
        HelloPublicKeyBase64 = Convert.ToBase64String(
            HelloSignatureVerifierTests.ToBCryptPublicBlob(rsa.ExportParameters(false))),
    };

    private static MemoryStore ReadyStore(RSA rsa, string wrapped)
    {
        var settings = NewSettings(rsa) with
        {
            WrappedSecretBase64 = wrapped,
            Provisioning = false,
        };
        return new MemoryStore(settings);
    }

    private static byte[] Sign(RSA rsa, BrokerChallenge challenge) =>
        rsa.SignData(Convert.FromBase64String(challenge.PayloadBase64),
            HashAlgorithmName.SHA256, RSASignaturePadding.Pss);
}
