using System.Security.Cryptography;
using System.Text;
using VaultDrop.Broker;
using VaultDrop.Core.Broker;
using VaultDrop.Core.Engine;

namespace VaultDrop.Core.Tests.Broker;

public sealed class BrokerRequestTests
{
    private sealed class Store(BrokerSettings settings) : IBrokerSettingsStore
    {
        public BrokerSettings Value { get; private set; } = settings;
        public BrokerSettings Load() => Value;
        public void Save(BrokerSettings settings) => Value = settings;
    }

    private sealed class XorProtector : ISecretProtector
    {
        public byte[] Protect(ReadOnlySpan<byte> plaintext) => plaintext.ToArray().Select(b => (byte)(b ^ 0x5a)).ToArray();
        public byte[] Unprotect(ReadOnlySpan<byte> ciphertext) => Protect(ciphertext);
    }

    private sealed class Vault : IBrokerVaultPlatform
    {
        public int Unlocks { get; private set; }
        public int Locks { get; private set; }
        public int Enrolments { get; private set; }
        public int ExistingEnrolmentProofs { get; private set; }
        public bool FailAfterUnlock { get; set; }
        public bool NoOpLock { get; set; }
        public bool PauseNextStatusAfterSnapshot { get; set; }
        public TaskCompletionSource StatusSnapshotTaken { get; } = new(
            TaskCreationOptions.RunContinuationsAsynchronously);
        public TaskCompletionSource ReleaseStatusSnapshot { get; } = new(
            TaskCreationOptions.RunContinuationsAsynchronously);
        public VaultState State { get; private set; } = VaultState.NoVault;
        public async Task<VaultStatus> GetStatusAsync(CancellationToken cancellationToken = default)
        {
            var snapshot = State;
            if (PauseNextStatusAfterSnapshot)
            {
                PauseNextStatusAfterSnapshot = false;
                StatusSnapshotTaken.TrySetResult();
                await ReleaseStatusSnapshot.Task.WaitAsync(cancellationToken);
            }
            return new VaultStatus(snapshot, snapshot == VaultState.Unlocked ? "V:" : null, null);
        }
        public Task<PlatformCreateResult> CreateAsync(int sizeMb, ReadOnlyMemory<char> secret,
            IProgress<string>? progress = null, CancellationToken cancellationToken = default)
        {
            State = VaultState.Locked;
            return Task.FromResult(new PlatformCreateResult(
                "111111-222222-333333-444444-555555-666666-777777-888888",
                "{11111111-1111-1111-1111-111111111111}"));
        }
        public Task<PlatformCreateResult> ResumeCreateAsync(ReadOnlyMemory<char> secret,
            CancellationToken cancellationToken = default) =>
            Task.FromResult(new PlatformCreateResult(
                "111111-222222-333333-444444-555555-666666-777777-888888",
                "{11111111-1111-1111-1111-111111111111}"));
        public Task<string> EnrolExistingAsync(string recoveryPassword, ReadOnlyMemory<char> secret,
            CancellationToken cancellationToken = default)
        {
            Enrolments++;
            return Task.FromResult("{22222222-2222-2222-2222-222222222222}");
        }
        public Task<string?> VerifyExistingEnrolmentAsync(string recoveryPassword,
            ReadOnlyMemory<char> secret, CancellationToken cancellationToken = default)
        {
            ExistingEnrolmentProofs++;
            State = VaultState.Locked;
            return Task.FromResult<string?>("{22222222-2222-2222-2222-222222222222}");
        }
        public Task UnlockAsync(ReadOnlyMemory<char> secret, CancellationToken cancellationToken = default)
        {
            Unlocks++;
            State = VaultState.Unlocked;
            return FailAfterUnlock
                ? Task.FromException(new VaultOperationException(
                    "Assigning the drive letter failed after unlock.", "injected"))
                : Task.CompletedTask;
        }
        public Task UnlockWithRecoveryAsync(string recoveryPassword, CancellationToken cancellationToken = default) => Task.CompletedTask;
        public Task LockAsync(CancellationToken cancellationToken = default)
        {
            Locks++;
            if (!NoOpLock) State = VaultState.Locked;
            return Task.CompletedTask;
        }
    }

    [Fact]
    public async Task PingIdentifiesTheBuildWithoutAddingNewWireFields()
    {
        var (rsa, dispatcher, _) = NewReadyDispatcher();
        using var key = rsa;
        var reply = await dispatcher.DispatchAsync(new BrokerRequest
        {
            RequestId = Guid.NewGuid().ToString("N"), Command = BrokerCommands.Ping,
        });
        Assert.True(reply.Success);
        Assert.True(ProductBuild.Matches(reply.Message));
        Assert.False(ProductBuild.Matches(null));
        Assert.False(ProductBuild.Matches("VaultDrop/1/1.0.0.0"));
        Assert.False(ProductBuild.Matches("VaultDrop/2/" + ProductBuild.Number));
    }

    [Fact]
    public async Task UnknownOrOverSpecifiedCommandsFailClosed()
    {
        var (_, dispatcher, _) = NewReadyDispatcher();

        var unknown = await dispatcher.DispatchAsync(new BrokerRequest
        {
            RequestId = Guid.NewGuid().ToString("N"),
            Command = "please-run-anything",
        });
        var overspecified = await dispatcher.DispatchAsync(new BrokerRequest
        {
            RequestId = Guid.NewGuid().ToString("N"),
            Command = BrokerCommands.Status,
            RecoveryPassword = "should-not-be-here",
        });

        Assert.False(unknown.Success);
        Assert.Equal(BrokerErrorCodes.InvalidRequest, unknown.ErrorCode);
        Assert.False(overspecified.Success);
        Assert.Equal(BrokerErrorCodes.InvalidRequest, overspecified.ErrorCode);
    }

    [Fact]
    public async Task CompleteUnlockReturnsStatusButNeverSecretMaterial()
    {
        var (rsa, dispatcher, vault) = NewReadyDispatcher();
        using (rsa)
        {
            var begin = await dispatcher.DispatchAsync(new BrokerRequest
            {
                RequestId = Guid.NewGuid().ToString("N"),
                Command = BrokerCommands.BeginUnlock,
            });
            var challenge = Assert.IsType<BrokerChallenge>(begin.Challenge);
            var signature = rsa.SignData(Convert.FromBase64String(challenge.PayloadBase64),
                HashAlgorithmName.SHA256, RSASignaturePadding.Pss);

            var response = await dispatcher.DispatchAsync(new BrokerRequest
            {
                RequestId = Guid.NewGuid().ToString("N"),
                Command = BrokerCommands.CompleteUnlock,
                ChallengeId = challenge.Id,
                SignatureBase64 = Convert.ToBase64String(signature),
            });

            Assert.True(response.Success, response.Message);
            Assert.Equal(1, vault.Unlocks);
            Assert.NotNull(response.Status);
            await using var encoded = new MemoryStream();
            await PipeJsonProtocol.WriteAsync(encoded, response);
            var wire = Encoding.UTF8.GetString(encoded.ToArray());
            Assert.DoesNotContain("wrappedSecret", wire, StringComparison.OrdinalIgnoreCase);
            Assert.DoesNotContain("recoveryPassword", wire, StringComparison.OrdinalIgnoreCase);
            Assert.DoesNotContain("password", wire, StringComparison.OrdinalIgnoreCase);
        }
    }

    [Fact]
    public async Task EnrolExistingAcceptsOnlySignedChallengeAndRecoveryKey()
    {
        var rsa = RSA.Create(2048);
        var protector = new XorProtector();
        var settings = new BrokerSettings
        {
            OwnerSid = "S-1-5-21-1000-1001-1002-1003",
            VhdPath = Path.Combine(
                Path.GetPathRoot(Path.GetTempPath())!, "VaultDrop", "vault.vhdx"),
            HelloPublicKeyBase64 = Convert.ToBase64String(
                HelloSignatureVerifierTests.ToBCryptPublicBlob(rsa.ExportParameters(false))),
        };
        var vault = new Vault();
        var dispatcher = new BrokerRequestDispatcher(
            new BrokerCoordinator(new Store(settings), protector, vault));
        using (rsa)
        {
            var begin = await dispatcher.DispatchAsync(new BrokerRequest
            {
                RequestId = Guid.NewGuid().ToString("N"),
                Command = BrokerCommands.BeginEnrolExisting,
            });
            var challenge = Assert.IsType<BrokerChallenge>(begin.Challenge);
            var signature = rsa.SignData(Convert.FromBase64String(challenge.PayloadBase64),
                HashAlgorithmName.SHA256, RSASignaturePadding.Pss);

            var response = await dispatcher.DispatchAsync(new BrokerRequest
            {
                RequestId = Guid.NewGuid().ToString("N"),
                Command = BrokerCommands.CompleteEnrolExisting,
                ChallengeId = challenge.Id,
                SignatureBase64 = Convert.ToBase64String(signature),
                RecoveryPassword = "111111-222222-333333-444444-555555-666666-777777-888888",
            });

            Assert.True(response.Success, response.Message);
            Assert.NotNull(response.Status);
        }
    }

    [Fact]
    public async Task EnrolExistingReadyRetryReturnsSuccessOnlyAfterFreshProofWithoutAddingAProtector()
    {
        var (rsa, dispatcher, vault) = NewReadyDispatcher();
        using (rsa)
        {
            var begin = await dispatcher.DispatchAsync(new BrokerRequest
            {
                RequestId = Guid.NewGuid().ToString("N"),
                Command = BrokerCommands.BeginEnrolExisting,
            });
            var challenge = Assert.IsType<BrokerChallenge>(begin.Challenge);
            var signature = rsa.SignData(Convert.FromBase64String(challenge.PayloadBase64),
                HashAlgorithmName.SHA256, RSASignaturePadding.Pss);

            var response = await dispatcher.DispatchAsync(new BrokerRequest
            {
                RequestId = Guid.NewGuid().ToString("N"),
                Command = BrokerCommands.CompleteEnrolExisting,
                ChallengeId = challenge.Id,
                SignatureBase64 = Convert.ToBase64String(signature),
                RecoveryPassword =
                    "111111-222222-333333-444444-555555-666666-777777-888888",
            });

            Assert.True(response.Success, response.Message);
            Assert.Equal(0, vault.Enrolments);
            Assert.Equal(1, vault.ExistingEnrolmentProofs);
            Assert.Equal(VaultState.Locked, response.Status?.State);
        }
    }

    [Fact]
    public async Task RecoveryDeliveryAcknowledgementRequiresItsOwnSignedChallenge()
    {
        using var rsa = RSA.Create(2048);
        var store = new Store(new BrokerSettings
        {
            OwnerSid = "S-1-5-21-1000-1001-1002-1003",
            VhdPath = @"C:\Users\Example\Documents\VaultDrop.vhdx",
            HelloPublicKeyBase64 = Convert.ToBase64String(
                HelloSignatureVerifierTests.ToBCryptPublicBlob(rsa.ExportParameters(false))),
        });
        var dispatcher = new BrokerRequestDispatcher(
            new BrokerCoordinator(store, new XorProtector(), new Vault()));
        var beginCreate = await dispatcher.DispatchAsync(new BrokerRequest
        {
            RequestId = Guid.NewGuid().ToString("N"),
            Command = BrokerCommands.BeginCreate,
        });
        var createChallenge = Assert.IsType<BrokerChallenge>(beginCreate.Challenge);
        var create = await dispatcher.DispatchAsync(new BrokerRequest
        {
            RequestId = Guid.NewGuid().ToString("N"),
            Command = BrokerCommands.CompleteCreate,
            ChallengeId = createChallenge.Id,
            SignatureBase64 = Convert.ToBase64String(rsa.SignData(
                Convert.FromBase64String(createChallenge.PayloadBase64),
                HashAlgorithmName.SHA256, RSASignaturePadding.Pss)),
            SizeMb = 512,
        });
        var created = Assert.IsType<CreateVaultResult>(create.CreateResult);

        var unsigned = await dispatcher.DispatchAsync(new BrokerRequest
        {
            RequestId = Guid.NewGuid().ToString("N"),
            Command = BrokerCommands.CompleteRecoveryAck,
            ChallengeId = createChallenge.Id,
            SignatureBase64 = Convert.ToBase64String(new byte[256]),
            RecoveryDeliveryId = created.RecoveryDeliveryId,
        });
        Assert.False(unsigned.Success);
        Assert.NotNull(store.Value.PendingRecoveryBase64);

        var beginAck = await dispatcher.DispatchAsync(new BrokerRequest
        {
            RequestId = Guid.NewGuid().ToString("N"),
            Command = BrokerCommands.BeginRecoveryAck,
        });
        var ackChallenge = Assert.IsType<BrokerChallenge>(beginAck.Challenge);
        var acknowledged = await dispatcher.DispatchAsync(new BrokerRequest
        {
            RequestId = Guid.NewGuid().ToString("N"),
            Command = BrokerCommands.CompleteRecoveryAck,
            ChallengeId = ackChallenge.Id,
            SignatureBase64 = Convert.ToBase64String(rsa.SignData(
                Convert.FromBase64String(ackChallenge.PayloadBase64),
                HashAlgorithmName.SHA256, RSASignaturePadding.Pss)),
            RecoveryDeliveryId = created.RecoveryDeliveryId,
        });

        Assert.True(acknowledged.Success, acknowledged.Message);
        Assert.Null(store.Value.PendingRecoveryBase64);
        Assert.Equal(created.RecoveryDeliveryId, store.Value.AcknowledgedRecoveryDeliveryId);
    }

    [Fact]
    public async Task FailedOpenCapableRequest_InvokesFailLockRecoveryBeforeReturning()
    {
        var (rsa, dispatcher, vault) = NewReadyDispatcher(recoverFailedOpen: true);
        vault.FailAfterUnlock = true;
        using (rsa)
        {
            var begin = await dispatcher.DispatchAsync(new BrokerRequest
            {
                RequestId = Guid.NewGuid().ToString("N"),
                Command = BrokerCommands.BeginUnlock,
            });
            var challenge = Assert.IsType<BrokerChallenge>(begin.Challenge);
            var signature = rsa.SignData(Convert.FromBase64String(challenge.PayloadBase64),
                HashAlgorithmName.SHA256, RSASignaturePadding.Pss);

            var response = await dispatcher.DispatchAsync(new BrokerRequest
            {
                RequestId = Guid.NewGuid().ToString("N"),
                Command = BrokerCommands.CompleteUnlock,
                ChallengeId = challenge.Id,
                SignatureBase64 = Convert.ToBase64String(signature),
            });

            Assert.False(response.Success);
            Assert.Equal(1, vault.Unlocks);
            Assert.Equal(1, vault.Locks);
            Assert.Equal(VaultState.Locked, vault.State);
        }
    }

    [Fact]
    public async Task FailedRecoveryProof_DoesNotSignalVaultOpenedOrResetTheUnlockLease()
    {
        const string correctRecovery = "111111-222222-333333-444444-555555-666666-777777-888888";
        const string wrongRecovery = "000000-000000-000000-000000-000000-000000-000000-000000";
        var runner = new AlreadyOpenRecoveryRunner(correctRecovery);
        var vhdPath = Path.Combine(Path.GetTempPath(), $"VaultDrop-recovery-{Guid.NewGuid():N}.vhdx");
        File.WriteAllText(vhdPath, "test fixture");
        var vaultOpened = 0;
        using var rsa = RSA.Create(2048);
        try
        {
            var coordinator = new BrokerCoordinator(
                new Store(new BrokerSettings
                {
                    OwnerSid = "S-1-5-21-1000-1001-1002-1003",
                    VhdPath = @"C:\Users\Example\Documents\VaultDrop.vhdx",
                    HelloPublicKeyBase64 = Convert.ToBase64String(
                        HelloSignatureVerifierTests.ToBCryptPublicBlob(rsa.ExportParameters(false))),
                }),
                new XorProtector(),
                new VaultBrokerPlatform(vhdPath, new VaultEngine(runner)));
            var dispatcher = new BrokerRequestDispatcher(
                coordinator, vaultOpened: () => vaultOpened++);

            var response = await dispatcher.DispatchAsync(new BrokerRequest
            {
                RequestId = Guid.NewGuid().ToString("N"),
                Command = BrokerCommands.RecoveryUnlock,
                RecoveryPassword = wrongRecovery,
            });

            Assert.False(response.Success);
            Assert.Equal(BrokerErrorCodes.OperationFailed, response.ErrorCode);
            Assert.Equal(0, vaultOpened);
            Assert.False(runner.IsUnlocked);
        }
        finally { File.Delete(vhdPath); }
    }

    [Fact]
    public async Task Lock_DoesNotCloseTheLeaseWhenPostLockStatusIsStillOpen()
    {
        var closedSignals = 0;
        var (rsa, dispatcher, vault) = NewReadyDispatcher(
            vaultClosed: () => closedSignals++);
        using (rsa)
        {
            vault.NoOpLock = true;
            await vault.UnlockAsync(new string('A', 64).AsMemory());

            var response = await dispatcher.DispatchAsync(new BrokerRequest
            {
                RequestId = Guid.NewGuid().ToString("N"),
                Command = BrokerCommands.Lock,
            });

            Assert.False(response.Success);
            Assert.Equal(BrokerErrorCodes.OperationFailed, response.ErrorCode);
            Assert.Equal(VaultState.Unlocked, vault.State);
            Assert.Equal(0, closedSignals);
        }
    }

    [Fact]
    public async Task FailedOrdinaryLock_EntersQuarantineAndCancelsLaterPrivilegedWork()
    {
        using var quarantine = new CancellationTokenSource();
        var closedSignals = 0;
        var recoveryCalls = 0;
        var (rsa, _, vault) = NewReadyDispatcher();
        using (rsa)
        {
            var protector = new XorProtector();
            var plaintext = Encoding.ASCII.GetBytes(new string('C', 64));
            var settings = new BrokerSettings
            {
                OwnerSid = "S-1-5-21-1000-1001-1002-1003",
                VhdPath = @"C:\Users\Example\Documents\VaultDrop.vhdx",
                HelloPublicKeyBase64 = Convert.ToBase64String(
                    HelloSignatureVerifierTests.ToBCryptPublicBlob(rsa.ExportParameters(false))),
            };
            var payload = BrokerSecretPayload.Create(plaintext, settings);
            settings = settings with
            {
                WrappedSecretBase64 = Convert.ToBase64String(protector.Protect(payload)),
            };
            CryptographicOperations.ZeroMemory(payload);
            var coordinator = new BrokerCoordinator(new Store(settings), protector, vault);
            var dispatcher = new BrokerRequestDispatcher(coordinator,
                vaultClosed: () => closedSignals++,
                operationCancellationToken: () => quarantine.Token,
                failLockRequired: () =>
                {
                    recoveryCalls++;
                    quarantine.Cancel();
                    return Task.CompletedTask;
                });
            vault.NoOpLock = true;
            await vault.UnlockAsync(new string('A', 64).AsMemory());

            var response = await dispatcher.DispatchAsync(new BrokerRequest
            {
                RequestId = Guid.NewGuid().ToString("N"),
                Command = BrokerCommands.Lock,
            });

            Assert.False(response.Success);
            Assert.Equal(1, recoveryCalls);
            Assert.Equal(0, closedSignals);
            Assert.True(quarantine.IsCancellationRequested);

            await Assert.ThrowsAnyAsync<OperationCanceledException>(() =>
                dispatcher.DispatchAsync(new BrokerRequest
                {
                    RequestId = Guid.NewGuid().ToString("N"),
                    Command = BrokerCommands.BeginUnlock,
                }));
        }
    }

    [Fact]
    public async Task LockStatusAndCloseCallbackCannotRaceAPhysicalUnlock()
    {
        var callbacks = new List<string>();
        var (rsa, dispatcher, vault) = NewReadyDispatcher(
            vaultClosed: () => callbacks.Add("closed"),
            vaultOpened: () => callbacks.Add("opened"));
        using (rsa)
        {
            await vault.UnlockAsync(new string('A', 64).AsMemory());
            var unlocksBeforeRace = vault.Unlocks;
            vault.PauseNextStatusAfterSnapshot = true;

            var locking = dispatcher.DispatchAsync(new BrokerRequest
            {
                RequestId = Guid.NewGuid().ToString("N"),
                Command = BrokerCommands.Lock,
            });
            await vault.StatusSnapshotTaken.Task.WaitAsync(TimeSpan.FromSeconds(2));

            var begin = await dispatcher.DispatchAsync(new BrokerRequest
            {
                RequestId = Guid.NewGuid().ToString("N"),
                Command = BrokerCommands.BeginUnlock,
            });
            var challenge = Assert.IsType<BrokerChallenge>(begin.Challenge);
            var signature = rsa.SignData(Convert.FromBase64String(challenge.PayloadBase64),
                HashAlgorithmName.SHA256, RSASignaturePadding.Pss);
            var unlocking = dispatcher.DispatchAsync(new BrokerRequest
            {
                RequestId = Guid.NewGuid().ToString("N"),
                Command = BrokerCommands.CompleteUnlock,
                ChallengeId = challenge.Id,
                SignatureBase64 = Convert.ToBase64String(signature),
            });

            await Task.Delay(50);
            Assert.Equal(unlocksBeforeRace, vault.Unlocks);

            vault.ReleaseStatusSnapshot.TrySetResult();
            var lockResponse = await locking.WaitAsync(TimeSpan.FromSeconds(2));
            var unlockResponse = await unlocking.WaitAsync(TimeSpan.FromSeconds(2));

            Assert.True(lockResponse.Success, lockResponse.Message);
            Assert.Equal(VaultState.Locked, lockResponse.Status?.State);
            Assert.True(unlockResponse.Success, unlockResponse.Message);
            Assert.Equal(VaultState.Unlocked, unlockResponse.Status?.State);
            Assert.Equal(["closed", "opened"], callbacks);
            Assert.Equal(VaultState.Unlocked, vault.State);
        }
    }

    [Fact]
    public async Task HelloChallengeIssuedBeforeSafetyLockCannotReopenAfterVerifiedClose()
    {
        using var operations = new BrokerOperationController();
        var (rsa, dispatcher, vault) = NewReadyDispatcher(
            operationCancellationToken: () => operations.CurrentToken);
        using (rsa)
        {
            var begin = await dispatcher.DispatchAsync(new BrokerRequest
            {
                RequestId = Guid.NewGuid().ToString("N"),
                Command = BrokerCommands.BeginUnlock,
            });
            var staleChallenge = Assert.IsType<BrokerChallenge>(begin.Challenge);
            var staleSignature = rsa.SignData(
                Convert.FromBase64String(staleChallenge.PayloadBase64),
                HashAlgorithmName.SHA256, RSASignaturePadding.Pss);

            operations.BeginSafetyLock();
            await vault.LockAsync();
            operations.EndSafetyLock(verifiedClosed: true);

            var staleCompletion = await dispatcher.DispatchAsync(new BrokerRequest
            {
                RequestId = Guid.NewGuid().ToString("N"),
                Command = BrokerCommands.CompleteUnlock,
                ChallengeId = staleChallenge.Id,
                SignatureBase64 = Convert.ToBase64String(staleSignature),
            });

            Assert.False(staleCompletion.Success);
            Assert.Equal(BrokerErrorCodes.InvalidChallenge, staleCompletion.ErrorCode);
            Assert.Equal(VaultState.Locked, vault.State);
            Assert.Equal(0, vault.Unlocks);

            var freshBegin = await dispatcher.DispatchAsync(new BrokerRequest
            {
                RequestId = Guid.NewGuid().ToString("N"),
                Command = BrokerCommands.BeginUnlock,
            });
            var freshChallenge = Assert.IsType<BrokerChallenge>(freshBegin.Challenge);
            var freshSignature = rsa.SignData(
                Convert.FromBase64String(freshChallenge.PayloadBase64),
                HashAlgorithmName.SHA256, RSASignaturePadding.Pss);
            var freshCompletion = await dispatcher.DispatchAsync(new BrokerRequest
            {
                RequestId = Guid.NewGuid().ToString("N"),
                Command = BrokerCommands.CompleteUnlock,
                ChallengeId = freshChallenge.Id,
                SignatureBase64 = Convert.ToBase64String(freshSignature),
            });

            Assert.True(freshCompletion.Success, freshCompletion.Message);
            Assert.Equal(VaultState.Unlocked, vault.State);
        }
    }

    [Fact]
    public async Task BrokerLockInvalidatesPreLockHelloChallengeBeforeReturningVerifiedClosed()
    {
        using var operations = new BrokerOperationController();
        var (rsa, dispatcher, vault) = NewReadyDispatcher(
            verifiedLockOperations: operations);
        using (rsa)
        {
            var begin = await dispatcher.DispatchAsync(new BrokerRequest
            {
                RequestId = Guid.NewGuid().ToString("N"),
                Command = BrokerCommands.BeginUnlock,
            });
            var staleChallenge = Assert.IsType<BrokerChallenge>(begin.Challenge);
            var staleSignature = rsa.SignData(
                Convert.FromBase64String(staleChallenge.PayloadBase64),
                HashAlgorithmName.SHA256, RSASignaturePadding.Pss);

            var lockResponse = await dispatcher.DispatchAsync(new BrokerRequest
            {
                RequestId = Guid.NewGuid().ToString("N"),
                Command = BrokerCommands.Lock,
            });

            Assert.True(lockResponse.Success, lockResponse.Message);
            Assert.Equal(VaultState.Locked, lockResponse.Status?.State);

            var staleCompletion = await dispatcher.DispatchAsync(new BrokerRequest
            {
                RequestId = Guid.NewGuid().ToString("N"),
                Command = BrokerCommands.CompleteUnlock,
                ChallengeId = staleChallenge.Id,
                SignatureBase64 = Convert.ToBase64String(staleSignature),
            });

            Assert.False(staleCompletion.Success);
            Assert.Equal(BrokerErrorCodes.InvalidChallenge, staleCompletion.ErrorCode);
            Assert.Equal(VaultState.Locked, vault.State);
            Assert.Equal(0, vault.Unlocks);

            var freshBegin = await dispatcher.DispatchAsync(new BrokerRequest
            {
                RequestId = Guid.NewGuid().ToString("N"),
                Command = BrokerCommands.BeginUnlock,
            });
            var freshChallenge = Assert.IsType<BrokerChallenge>(freshBegin.Challenge);
            var freshSignature = rsa.SignData(
                Convert.FromBase64String(freshChallenge.PayloadBase64),
                HashAlgorithmName.SHA256, RSASignaturePadding.Pss);
            var freshCompletion = await dispatcher.DispatchAsync(new BrokerRequest
            {
                RequestId = Guid.NewGuid().ToString("N"),
                Command = BrokerCommands.CompleteUnlock,
                ChallengeId = freshChallenge.Id,
                SignatureBase64 = Convert.ToBase64String(freshSignature),
            });

            Assert.True(freshCompletion.Success, freshCompletion.Message);
            Assert.Equal(VaultState.Unlocked, vault.State);
        }
    }

    private static (RSA Rsa, BrokerRequestDispatcher Dispatcher, Vault Vault) NewReadyDispatcher(
        bool recoverFailedOpen = false, Action? vaultClosed = null,
        Action? vaultOpened = null,
        Func<CancellationToken>? operationCancellationToken = null,
        BrokerOperationController? verifiedLockOperations = null)
    {
        var rsa = RSA.Create(2048);
        var protector = new XorProtector();
        var plaintext = Encoding.ASCII.GetBytes(new string('C', 64));
        var settings = new BrokerSettings
        {
            OwnerSid = "S-1-5-21-1000-1001-1002-1003",
            VhdPath = @"C:\Users\Example\Documents\VaultDrop.vhdx",
            HelloPublicKeyBase64 = Convert.ToBase64String(
                HelloSignatureVerifierTests.ToBCryptPublicBlob(rsa.ExportParameters(false))),
        };
        var payload = BrokerSecretPayload.Create(plaintext, settings);
        settings = settings with
        {
            WrappedSecretBase64 = Convert.ToBase64String(protector.Protect(payload)),
        };
        CryptographicOperations.ZeroMemory(payload);
        var vault = new Vault();
        var coordinator = new BrokerCoordinator(new Store(settings), protector, vault);
        operationCancellationToken ??= verifiedLockOperations is null
            ? null
            : () => verifiedLockOperations.CurrentToken;
        Func<CancellationToken, Task<VaultStatus>>? verifiedLock = verifiedLockOperations is null
            ? null
            : async cancellationToken =>
            {
                verifiedLockOperations.BeginSafetyLock();
                var verifiedClosed = false;
                try
                {
                    await coordinator.LockAsync(cancellationToken);
                    var status = await coordinator.GetStatusAsync(cancellationToken);
                    if (status.State is VaultState.Unlocked or VaultState.MountedLocked)
                        throw new InvalidOperationException("Injected client lock did not close the vault.");
                    verifiedClosed = true;
                    return status;
                }
                finally
                {
                    verifiedLockOperations.EndSafetyLock(verifiedClosed);
                }
            };
        Func<Task>? failLockRequired = null;
        if (recoverFailedOpen)
        {
            failLockRequired = async () =>
            {
                await coordinator.LockAsync();
                var status = await coordinator.GetStatusAsync();
                if (status.State is VaultState.Unlocked or VaultState.MountedLocked)
                    throw new InvalidOperationException("Injected fail-lock did not close the vault.");
            };
        }
        return (rsa, new BrokerRequestDispatcher(coordinator,
            vaultOpened: vaultOpened,
            vaultClosed: vaultClosed,
            operationCancellationToken: operationCancellationToken,
            failLockRequired: failLockRequired,
            verifiedLock: verifiedLock), vault);
    }
}
