using System.Security.Cryptography;
using VaultDrop.Core.Broker;
using VaultDrop.Core.Engine;

namespace VaultDrop.Core.Tests.Broker;

public sealed class PendingRecoveryRepairTests
{
    private const string Recovery =
        "111111-222222-333333-444444-555555-666666-777777-888888";
    private const string BeginRepair = "begin-recovery-repair";
    private const string CompleteRepair = "complete-recovery-repair";

    private sealed class Store(BrokerSettings settings) : IBrokerSettingsStore
    {
        public BrokerSettings Value { get; private set; } = settings;
        public bool FailNextSave { get; set; }

        public BrokerSettings Load() => Value;

        public void Save(BrokerSettings settings)
        {
            if (FailNextSave)
            {
                FailNextSave = false;
                throw new IOException("simulated atomic settings-save failure");
            }
            Value = settings;
        }
    }

    private sealed class Protector : ISecretProtector
    {
        public List<string> Deleted { get; } = [];
        public Action<string>? BeforeDelete { get; set; }

        public byte[] Protect(ReadOnlySpan<byte> plaintext) =>
            plaintext.ToArray().Select(value => (byte)(value ^ 0x5a)).ToArray();

        public byte[] Unprotect(ReadOnlySpan<byte> ciphertext) => Protect(ciphertext);

        public void Delete(ReadOnlySpan<byte> ciphertext)
        {
            var encoded = Convert.ToBase64String(ciphertext);
            BeforeDelete?.Invoke(encoded);
            Deleted.Add(encoded);
        }
    }

    private sealed class Vault : IBrokerVaultPlatform
    {
        public VaultState State { get; private set; } = VaultState.NoVault;
        public int Enrolments { get; private set; }
        public int ExistingEnrolmentProofs { get; private set; }
        public int DeviceUnlocks { get; private set; }
        public int Locks { get; private set; }
        public string? LastRecovery { get; private set; }
        public List<string> RemovedProtectorIds { get; } = [];

        public Task<VaultStatus> GetStatusAsync(CancellationToken cancellationToken = default) =>
            Task.FromResult(new VaultStatus(
                State, State == VaultState.Unlocked ? "V:" : null, null));

        public Task<PlatformCreateResult> CreateAsync(int sizeMb, ReadOnlyMemory<char> secret,
            IProgress<string>? progress = null, CancellationToken cancellationToken = default)
        {
            State = VaultState.Locked;
            return Task.FromResult(new PlatformCreateResult(
                Recovery, "{11111111-1111-1111-1111-111111111111}"));
        }

        public Task<string> EnrolExistingAsync(string recoveryPassword,
            ReadOnlyMemory<char> secret, CancellationToken cancellationToken = default)
        {
            Enrolments++;
            LastRecovery = recoveryPassword;
            State = VaultState.Locked;
            return Task.FromResult("{22222222-2222-2222-2222-222222222222}");
        }

        public Task<string?> VerifyExistingEnrolmentAsync(string recoveryPassword,
            ReadOnlyMemory<char> secret, CancellationToken cancellationToken = default)
        {
            ExistingEnrolmentProofs++;
            LastRecovery = recoveryPassword;
            State = VaultState.Locked;
            return Task.FromResult<string?>("{22222222-2222-2222-2222-222222222222}");
        }

        public Task UnlockAsync(ReadOnlyMemory<char> secret,
            CancellationToken cancellationToken = default)
        {
            DeviceUnlocks++;
            State = VaultState.Unlocked;
            return Task.CompletedTask;
        }

        public Task UnlockWithRecoveryAsync(string recoveryPassword,
            CancellationToken cancellationToken = default) => Task.CompletedTask;

        public Task LockAsync(CancellationToken cancellationToken = default)
        {
            Locks++;
            State = VaultState.Locked;
            return Task.CompletedTask;
        }

        public Task RemoveDeviceProtectorAsync(string protectorId,
            CancellationToken cancellationToken = default)
        {
            RemovedProtectorIds.Add(protectorId);
            return Task.CompletedTask;
        }
    }

    [Fact]
    public async Task PendingRepair_NewHelloProofAndRecoveryAtomicallyAcknowledgeTheSameDelivery()
    {
        using var oldHello = RSA.Create(2048);
        using var replacementHello = RSA.Create(2048);
        var store = new Store(NewSettings(oldHello));
        var protector = new Protector();
        var vault = new Vault();
        var vaultOpened = 0;
        var dispatcher = new BrokerRequestDispatcher(
            new BrokerCoordinator(store, protector, vault),
            vaultOpened: () => vaultOpened++);
        var created = await CreatePendingAsync(dispatcher, oldHello);
        var pendingBlob = store.Value.PendingRecoveryBase64!;
        var oldDeviceBlob = store.Value.WrappedSecretBase64!;
        protector.BeforeDelete = deleted =>
        {
            if (!string.Equals(deleted, pendingBlob, StringComparison.Ordinal)) return;
            Assert.Null(store.Value.PendingRecoveryBase64);
            Assert.Null(store.Value.PendingRecoveryDeliveryId);
            Assert.Equal(created.RecoveryDeliveryId,
                store.Value.AcknowledgedRecoveryDeliveryId);
        };

        var response = await CompletePendingRepairAsync(
            dispatcher, replacementHello, created.RecoveryDeliveryId!);

        Assert.True(response.Success, response.Message);
        Assert.Equal(Convert.ToBase64String(HelloSignatureVerifierTests.ToBCryptPublicBlob(
            replacementHello.ExportParameters(false))), store.Value.HelloPublicKeyBase64);
        Assert.Equal("{22222222-2222-2222-2222-222222222222}",
            store.Value.DeviceProtectorId);
        Assert.Null(store.Value.RetiredDeviceProtectorId);
        Assert.Contains("{11111111-1111-1111-1111-111111111111}",
            vault.RemovedProtectorIds);
        Assert.Equal(1, vault.Enrolments);
        Assert.Equal(1, vault.DeviceUnlocks);
        Assert.Equal(Recovery, vault.LastRecovery);
        Assert.Equal(1, vaultOpened);
        Assert.Contains(pendingBlob, protector.Deleted);
        Assert.Contains(oldDeviceBlob, protector.Deleted);
    }

    [Fact]
    public async Task PendingRepair_SaveFailurePreservesOldHelloDeliveryAndProtectedBlobs()
    {
        using var oldHello = RSA.Create(2048);
        using var replacementHello = RSA.Create(2048);
        var store = new Store(NewSettings(oldHello));
        var protector = new Protector();
        var vault = new Vault();
        var vaultOpened = 0;
        var dispatcher = new BrokerRequestDispatcher(
            new BrokerCoordinator(store, protector, vault),
            vaultOpened: () => vaultOpened++);
        var created = await CreatePendingAsync(dispatcher, oldHello);
        var before = store.Value;
        var deletedBeforeRepair = protector.Deleted.Count;
        store.FailNextSave = true;

        var response = await CompletePendingRepairAsync(
            dispatcher, replacementHello, created.RecoveryDeliveryId!);

        Assert.False(response.Success);
        Assert.Equal(BrokerErrorCodes.OperationFailed, response.ErrorCode);
        Assert.Equal(before, store.Value);
        Assert.DoesNotContain(before.PendingRecoveryBase64!,
            protector.Deleted.Skip(deletedBeforeRepair));
        Assert.DoesNotContain(before.WrappedSecretBase64!,
            protector.Deleted.Skip(deletedBeforeRepair));
        Assert.Equal(0, vault.Enrolments);
        Assert.Equal(0, vault.DeviceUnlocks);
        Assert.Equal(0, vault.Locks);
        Assert.Equal(VaultState.Locked, vault.State);
        Assert.Equal(0, vaultOpened);
    }

    [Fact]
    public async Task PendingRepair_RejectsAReplacementKeyThatDidNotSignItsChallenge()
    {
        using var oldHello = RSA.Create(2048);
        using var claimedReplacement = RSA.Create(2048);
        using var attacker = RSA.Create(2048);
        var store = new Store(NewSettings(oldHello));
        var vault = new Vault();
        var dispatcher = new BrokerRequestDispatcher(
            new BrokerCoordinator(store, new Protector(), vault));
        var created = await CreatePendingAsync(dispatcher, oldHello);
        var begin = await BeginPendingRepairAsync(dispatcher);

        var response = await dispatcher.DispatchAsync(new BrokerRequest
        {
            RequestId = Guid.NewGuid().ToString("N"),
            Command = CompleteRepair,
            ChallengeId = begin.Id,
            SignatureBase64 = Convert.ToBase64String(Sign(attacker, begin)),
            HelloPublicKeyBase64 = Convert.ToBase64String(
                HelloSignatureVerifierTests.ToBCryptPublicBlob(
                    claimedReplacement.ExportParameters(false))),
            RecoveryPassword = Recovery,
            RecoveryDeliveryId = created.RecoveryDeliveryId,
        });

        Assert.False(response.Success);
        Assert.Equal(BrokerErrorCodes.InvalidSignature, response.ErrorCode);
        Assert.Equal(0, vault.Enrolments);
        Assert.Equal(NewSettings(oldHello).HelloPublicKeyBase64,
            store.Value.HelloPublicKeyBase64);
    }

    [Fact]
    public async Task PendingRepair_RejectsARecoveryDeliveryIdentifierMismatch()
    {
        using var oldHello = RSA.Create(2048);
        using var replacementHello = RSA.Create(2048);
        var store = new Store(NewSettings(oldHello));
        var vault = new Vault();
        var dispatcher = new BrokerRequestDispatcher(
            new BrokerCoordinator(store, new Protector(), vault));
        _ = await CreatePendingAsync(dispatcher, oldHello);

        var response = await CompletePendingRepairAsync(
            dispatcher, replacementHello, Guid.NewGuid().ToString("N"));

        Assert.False(response.Success);
        Assert.Equal(BrokerErrorCodes.InvalidRequest, response.ErrorCode);
        Assert.Equal(0, vault.Enrolments);
        Assert.NotNull(store.Value.PendingRecoveryBase64);
        Assert.NotNull(store.Value.PendingRecoveryDeliveryId);
    }

    [Fact]
    public async Task PendingRepair_ResponseLossRetryProvesCommittedHelloRecoveryAndDeviceSecret()
    {
        using var oldHello = RSA.Create(2048);
        using var replacementHello = RSA.Create(2048);
        var store = new Store(NewSettings(oldHello));
        var vault = new Vault();
        var vaultOpened = 0;
        var dispatcher = new BrokerRequestDispatcher(
            new BrokerCoordinator(store, new Protector(), vault),
            vaultOpened: () => vaultOpened++);
        var created = await CreatePendingAsync(dispatcher, oldHello);
        var first = await CompletePendingRepairAsync(
            dispatcher, replacementHello, created.RecoveryDeliveryId!);
        Assert.True(first.Success, first.Message);

        // The first response is treated as lost. A restarted client reuses its
        // pending Hello slot and submits the exact delivery transaction again.
        var retried = await CompletePendingRepairAsync(
            dispatcher, replacementHello, created.RecoveryDeliveryId!);

        Assert.True(retried.Success, retried.Message);
        Assert.Equal(1, vault.Enrolments);
        Assert.Equal(2, vault.ExistingEnrolmentProofs);
        Assert.Equal(2, vault.DeviceUnlocks);
        Assert.Equal(Recovery, vault.LastRecovery);
        Assert.Equal(2, vaultOpened);
        Assert.Equal(created.RecoveryDeliveryId,
            store.Value.AcknowledgedRecoveryDeliveryId);
        Assert.Null(store.Value.PendingRecoveryDeliveryId);
    }

    [Fact]
    public async Task PendingRepair_AcknowledgementResponseLossAllowsRecoveryToReplaceLostOldHello()
    {
        using var oldHello = RSA.Create(2048);
        using var replacementHello = RSA.Create(2048);
        var store = new Store(NewSettings(oldHello));
        var vault = new Vault();
        var dispatcher = new BrokerRequestDispatcher(
            new BrokerCoordinator(store, new Protector(), vault));
        var created = await CreatePendingAsync(dispatcher, oldHello);
        await AcknowledgePendingAsync(
            dispatcher, oldHello, created.RecoveryDeliveryId!);

        // Treat the acknowledgement response as lost and the old Hello key as
        // reset. The saved delivery ID and recovery key must still authorise a
        // freshly signed replacement without the retired recovery blob.
        var repaired = await CompletePendingRepairAsync(
            dispatcher, replacementHello, created.RecoveryDeliveryId!);

        Assert.True(repaired.Success, repaired.Message);
        Assert.Equal(1, vault.ExistingEnrolmentProofs);
        Assert.Equal(1, vault.Enrolments);
        Assert.Equal(Convert.ToBase64String(HelloSignatureVerifierTests.ToBCryptPublicBlob(
            replacementHello.ExportParameters(false))), store.Value.HelloPublicKeyBase64);
        Assert.Equal(created.RecoveryDeliveryId,
            store.Value.AcknowledgedRecoveryDeliveryId);
        Assert.Null(store.Value.PendingRecoveryBase64);
        Assert.Null(store.Value.PendingRecoveryDeliveryId);
    }

    private static async Task<CreateVaultResult> CreatePendingAsync(
        BrokerRequestDispatcher dispatcher, RSA hello)
    {
        var begin = await dispatcher.DispatchAsync(new BrokerRequest
        {
            RequestId = Guid.NewGuid().ToString("N"),
            Command = BrokerCommands.BeginCreate,
        });
        var challenge = Assert.IsType<BrokerChallenge>(begin.Challenge);
        var created = await dispatcher.DispatchAsync(new BrokerRequest
        {
            RequestId = Guid.NewGuid().ToString("N"),
            Command = BrokerCommands.CompleteCreate,
            ChallengeId = challenge.Id,
            SignatureBase64 = Convert.ToBase64String(Sign(hello, challenge)),
            SizeMb = 512,
        });
        Assert.True(created.Success, created.Message);
        return Assert.IsType<CreateVaultResult>(created.CreateResult);
    }

    private static async Task<BrokerChallenge> BeginPendingRepairAsync(
        BrokerRequestDispatcher dispatcher)
    {
        var begin = await dispatcher.DispatchAsync(new BrokerRequest
        {
            RequestId = Guid.NewGuid().ToString("N"),
            Command = BeginRepair,
        });
        Assert.True(begin.Success, begin.Message);
        return Assert.IsType<BrokerChallenge>(begin.Challenge);
    }

    private static async Task AcknowledgePendingAsync(
        BrokerRequestDispatcher dispatcher, RSA hello, string recoveryDeliveryId)
    {
        var begin = await dispatcher.DispatchAsync(new BrokerRequest
        {
            RequestId = Guid.NewGuid().ToString("N"),
            Command = BrokerCommands.BeginRecoveryAck,
        });
        var challenge = Assert.IsType<BrokerChallenge>(begin.Challenge);
        var acknowledged = await dispatcher.DispatchAsync(new BrokerRequest
        {
            RequestId = Guid.NewGuid().ToString("N"),
            Command = BrokerCommands.CompleteRecoveryAck,
            ChallengeId = challenge.Id,
            SignatureBase64 = Convert.ToBase64String(Sign(hello, challenge)),
            RecoveryDeliveryId = recoveryDeliveryId,
        });
        Assert.True(acknowledged.Success, acknowledged.Message);
    }

    private static async Task<BrokerResponse> CompletePendingRepairAsync(
        BrokerRequestDispatcher dispatcher, RSA replacementHello,
        string recoveryDeliveryId)
    {
        var challenge = await BeginPendingRepairAsync(dispatcher);
        return await dispatcher.DispatchAsync(new BrokerRequest
        {
            RequestId = Guid.NewGuid().ToString("N"),
            Command = CompleteRepair,
            ChallengeId = challenge.Id,
            SignatureBase64 = Convert.ToBase64String(Sign(replacementHello, challenge)),
            HelloPublicKeyBase64 = Convert.ToBase64String(
                HelloSignatureVerifierTests.ToBCryptPublicBlob(
                    replacementHello.ExportParameters(false))),
            RecoveryPassword = Recovery,
            RecoveryDeliveryId = recoveryDeliveryId,
        });
    }

    private static BrokerSettings NewSettings(RSA hello) => new()
    {
        OwnerSid = "S-1-5-21-1000-1001-1002-1003",
        VhdPath = @"C:\Users\Example\Documents\VaultDrop.vhdx",
        HelloPublicKeyBase64 = Convert.ToBase64String(
            HelloSignatureVerifierTests.ToBCryptPublicBlob(
                hello.ExportParameters(false))),
    };

    private static byte[] Sign(RSA hello, BrokerChallenge challenge) =>
        hello.SignData(Convert.FromBase64String(challenge.PayloadBase64),
            HashAlgorithmName.SHA256, RSASignaturePadding.Pss);
}
