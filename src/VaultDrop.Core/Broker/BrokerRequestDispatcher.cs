using VaultDrop.Core.Engine;
using System.Diagnostics.CodeAnalysis;

namespace VaultDrop.Core.Broker;

/// <summary>Maps the fixed local RPC surface to broker operations.</summary>
public sealed class BrokerRequestDispatcher(BrokerCoordinator coordinator, Action? heartbeat = null,
    Action? vaultOpened = null, Action? vaultClosed = null,
    Func<CancellationToken>? operationCancellationToken = null,
    Func<Task>? failLockRequired = null,
    Func<CancellationToken, Task<VaultStatus>>? verifiedLock = null)
{
    private readonly SemaphoreSlim _lifecycleGate = new(1, 1);

    public async Task<BrokerResponse> DispatchAsync(BrokerRequest? request,
        CancellationToken cancellationToken = default)
    {
        var requestId = request?.RequestId ?? "";
        var failLockMayBeRequired = false;
        CancellationTokenSource? linkedOperation = null;
        var lifecycleGateHeld = false;
        var operationEpoch = CancellationToken.None;
        try
        {
            ValidateEnvelope(request);
            failLockMayBeRequired = RequiresFailLockRecovery(request.Command);
            var effectiveCancellation = cancellationToken;
            if (ShouldUseOperationCancellation(request.Command)
                && operationCancellationToken is not null)
            {
                operationEpoch = operationCancellationToken();
                linkedOperation = CancellationTokenSource.CreateLinkedTokenSource(
                    cancellationToken, operationEpoch);
                effectiveCancellation = linkedOperation.Token;
            }
            effectiveCancellation.ThrowIfCancellationRequested();
            if (IsLifecycleCommand(request.Command))
            {
                await _lifecycleGate.WaitAsync(effectiveCancellation);
                lifecycleGateHeld = true;
            }
            return request.Command switch
            {
                BrokerCommands.Ping => NoArguments(request,
                    () => Task.FromResult(BrokerResponse.Ok(requestId) with { Message = ProductBuild.ProtocolIdentity })),
                BrokerCommands.Status => await NoArgumentsAsync(request, async () =>
                    BrokerResponse.Ok(requestId, status: await coordinator.GetStatusAsync(effectiveCancellation))),
                BrokerCommands.BeginCreate => NoArguments(request, () => Task.FromResult(
                    BrokerResponse.Ok(requestId, coordinator.Begin(
                        BrokerOperation.CreateVault, operationEpoch)))),
                BrokerCommands.CompleteCreate => await CompleteCreateAsync(request, effectiveCancellation),
                BrokerCommands.BeginRecoveryAck => NoArguments(request, () => Task.FromResult(
                    BrokerResponse.Ok(requestId, coordinator.Begin(
                        BrokerOperation.AcknowledgeRecovery, operationEpoch)))),
                BrokerCommands.CompleteRecoveryAck => await CompleteRecoveryAckAsync(
                    request, effectiveCancellation),
                BrokerCommands.BeginEnrolExisting => NoArguments(request, () => Task.FromResult(
                    BrokerResponse.Ok(requestId, coordinator.Begin(
                        BrokerOperation.EnrolExistingVault, operationEpoch)))),
                BrokerCommands.CompleteEnrolExisting => await CompleteEnrolExistingAsync(request, effectiveCancellation),
                BrokerCommands.BeginUnlock => NoArguments(request, () => Task.FromResult(
                    BrokerResponse.Ok(requestId, coordinator.Begin(
                        BrokerOperation.UnlockVault, operationEpoch)))),
                BrokerCommands.CompleteUnlock => await CompleteUnlockAsync(request, effectiveCancellation),
                BrokerCommands.RecoveryUnlock => await RecoveryUnlockAsync(request, effectiveCancellation),
                BrokerCommands.BeginReenrol => NoArguments(request, () => Task.FromResult(
                    BrokerResponse.Ok(requestId, coordinator.Begin(
                        BrokerOperation.ReenrolWindowsHello, operationEpoch)))),
                BrokerCommands.CompleteReenrol => await CompleteReenrolAsync(request, effectiveCancellation),
                BrokerCommands.BeginRecoveryRepair => NoArguments(request, () => Task.FromResult(
                    BrokerResponse.Ok(requestId, coordinator.Begin(
                        BrokerOperation.RepairPendingRecovery, operationEpoch)))),
                BrokerCommands.CompleteRecoveryRepair => await CompleteRecoveryRepairAsync(
                    request, effectiveCancellation),
                BrokerCommands.Lock => await NoArgumentsAsync(request,
                    () => LockAsync(requestId, cancellationToken)),
                BrokerCommands.Heartbeat => NoArguments(request, () =>
                {
                    heartbeat?.Invoke();
                    return Task.FromResult(BrokerResponse.Ok(requestId));
                }),
                _ => throw InvalidRequest("Unknown broker command."),
            };
        }
        catch (BrokerSecurityException ex)
        {
            await RecoverFailLockRequiredOperationAsync(failLockMayBeRequired);
            return BrokerResponse.Fail(requestId, ex.Code, ex.Message);
        }
        catch (BrokerProtocolException ex)
        {
            await RecoverFailLockRequiredOperationAsync(failLockMayBeRequired);
            return BrokerResponse.Fail(requestId, ex.Code, ex.Message);
        }
        catch (VaultOperationException ex)
        {
            await RecoverFailLockRequiredOperationAsync(failLockMayBeRequired);
            return BrokerResponse.Fail(requestId, BrokerErrorCodes.OperationFailed, ex.Message);
        }
        catch (OperationCanceledException) when (cancellationToken.IsCancellationRequested
                                                 || linkedOperation?.IsCancellationRequested == true)
        {
            await RecoverFailLockRequiredOperationAsync(failLockMayBeRequired);
            throw;
        }
        catch
        {
            await RecoverFailLockRequiredOperationAsync(failLockMayBeRequired);
            return BrokerResponse.Fail(requestId, BrokerErrorCodes.OperationFailed,
                "The broker could not complete that operation.");
        }
        finally
        {
            if (lifecycleGateHeld) _lifecycleGate.Release();
            linkedOperation?.Dispose();
        }
    }

    private async Task RecoverFailLockRequiredOperationAsync(bool required)
    {
        if (required && failLockRequired is not null)
            await failLockRequired();
    }

    private static bool RequiresFailLockRecovery(string command) =>
        command == BrokerCommands.Lock || IsOpenCapable(command);

    private static bool IsLifecycleCommand(string command) =>
        command == BrokerCommands.Lock || IsOpenCapable(command);

    private static bool IsOpenCapable(string command) => command is
        BrokerCommands.CompleteCreate or
        BrokerCommands.CompleteEnrolExisting or
        BrokerCommands.CompleteUnlock or
        BrokerCommands.RecoveryUnlock or
        BrokerCommands.CompleteReenrol or
        BrokerCommands.CompleteRecoveryRepair;

    private static bool ShouldUseOperationCancellation(string command) =>
        command == BrokerCommands.Status || IsOpenCapable(command)
        || IsChallengeBegin(command);

    private static bool IsChallengeBegin(string command) => command is
        BrokerCommands.BeginCreate or
        BrokerCommands.BeginRecoveryAck or
        BrokerCommands.BeginEnrolExisting or
        BrokerCommands.BeginUnlock or
        BrokerCommands.BeginReenrol or
        BrokerCommands.BeginRecoveryRepair;

    private async Task<BrokerResponse> CompleteCreateAsync(BrokerRequest request, CancellationToken cancellationToken)
    {
        Require(request.ChallengeId, "challengeId");
        Require(request.SignatureBase64, "signatureBase64");
        if (request.SizeMb is null || request.RecoveryPassword is not null
            || request.HelloPublicKeyBase64 is not null || request.RecoveryDeliveryId is not null)
            throw InvalidRequest("The create request has invalid fields.");
        var signature = DecodeSignature(request.SignatureBase64!);
        try
        {
            var result = await coordinator.CompleteCreateAsync(request.ChallengeId!, signature,
                request.SizeMb.Value, cancellationToken: cancellationToken);
            return BrokerResponse.Ok(request.RequestId, createResult: result,
                status: await coordinator.GetStatusAsync(cancellationToken));
        }
        finally { System.Security.Cryptography.CryptographicOperations.ZeroMemory(signature); }
    }

    private async Task<BrokerResponse> CompleteUnlockAsync(BrokerRequest request, CancellationToken cancellationToken)
    {
        Require(request.ChallengeId, "challengeId");
        Require(request.SignatureBase64, "signatureBase64");
        if (request.SizeMb is not null || request.RecoveryPassword is not null
            || request.HelloPublicKeyBase64 is not null || request.RecoveryDeliveryId is not null)
            throw InvalidRequest("The unlock request has invalid fields.");
        var signature = DecodeSignature(request.SignatureBase64!);
        try
        {
            await coordinator.CompleteUnlockAsync(request.ChallengeId!, signature, cancellationToken);
            vaultOpened?.Invoke();
            return BrokerResponse.Ok(request.RequestId,
                status: await coordinator.GetStatusAsync(cancellationToken));
        }
        finally { System.Security.Cryptography.CryptographicOperations.ZeroMemory(signature); }
    }

    private async Task<BrokerResponse> LockAsync(string requestId,
        CancellationToken cancellationToken)
    {
        if (verifiedLock is not null)
        {
            var verifiedStatus = await verifiedLock(cancellationToken);
            return BrokerResponse.Ok(requestId, status: verifiedStatus);
        }
        await coordinator.LockAsync(cancellationToken);
        var status = await coordinator.GetStatusAsync(cancellationToken);
        if (status.State is VaultState.Unlocked or VaultState.MountedLocked)
            throw new VaultOperationException(
                "VaultDrop could not verify that the vault was closed.",
                $"The post-lock state was {status.State}.");
        vaultClosed?.Invoke();
        return BrokerResponse.Ok(requestId, status: status);
    }

    private async Task<BrokerResponse> CompleteRecoveryAckAsync(BrokerRequest request,
        CancellationToken cancellationToken)
    {
        Require(request.ChallengeId, "challengeId");
        Require(request.SignatureBase64, "signatureBase64");
        Require(request.RecoveryDeliveryId, "recoveryDeliveryId");
        if (request.SizeMb is not null || request.RecoveryPassword is not null
            || request.HelloPublicKeyBase64 is not null)
            throw InvalidRequest("The recovery acknowledgement request has invalid fields.");
        var signature = DecodeSignature(request.SignatureBase64!);
        try
        {
            await coordinator.CompleteRecoveryAcknowledgementAsync(request.ChallengeId!, signature,
                request.RecoveryDeliveryId!, cancellationToken);
            return BrokerResponse.Ok(request.RequestId);
        }
        finally { System.Security.Cryptography.CryptographicOperations.ZeroMemory(signature); }
    }

    private async Task<BrokerResponse> CompleteEnrolExistingAsync(BrokerRequest request,
        CancellationToken cancellationToken)
    {
        Require(request.ChallengeId, "challengeId");
        Require(request.SignatureBase64, "signatureBase64");
        Require(request.RecoveryPassword, "recoveryPassword");
        if (request.SizeMb is not null || request.HelloPublicKeyBase64 is not null
            || request.RecoveryDeliveryId is not null)
            throw InvalidRequest("The existing-vault request has invalid fields.");
        var signature = DecodeSignature(request.SignatureBase64!);
        try
        {
            await coordinator.CompleteEnrolExistingAsync(request.ChallengeId!, signature,
                request.RecoveryPassword!, cancellationToken);
            return BrokerResponse.Ok(request.RequestId,
                status: await coordinator.GetStatusAsync(cancellationToken));
        }
        finally { System.Security.Cryptography.CryptographicOperations.ZeroMemory(signature); }
    }

    private async Task<BrokerResponse> RecoveryUnlockAsync(BrokerRequest request, CancellationToken cancellationToken)
    {
        Require(request.RecoveryPassword, "recoveryPassword");
        if (request.SizeMb is not null || request.ChallengeId is not null || request.SignatureBase64 is not null
            || request.HelloPublicKeyBase64 is not null || request.RecoveryDeliveryId is not null)
            throw InvalidRequest("The recovery request has invalid fields.");
        await coordinator.UnlockWithRecoveryAsync(request.RecoveryPassword!, cancellationToken);
        vaultOpened?.Invoke();
        return BrokerResponse.Ok(request.RequestId,
            status: await coordinator.GetStatusAsync(cancellationToken));
    }

    private async Task<BrokerResponse> CompleteReenrolAsync(BrokerRequest request, CancellationToken cancellationToken)
    {
        Require(request.ChallengeId, "challengeId");
        Require(request.SignatureBase64, "signatureBase64");
        Require(request.RecoveryPassword, "recoveryPassword");
        Require(request.HelloPublicKeyBase64, "helloPublicKeyBase64");
        if (request.SizeMb is not null || request.RecoveryDeliveryId is not null)
            throw InvalidRequest("The re-enrolment request has invalid fields.");
        var signature = DecodeSignature(request.SignatureBase64!);
        var publicKey = DecodePublicKey(request.HelloPublicKeyBase64!);
        try
        {
            await coordinator.CompleteRecoveryReenrolAsync(request.ChallengeId!, signature, publicKey,
                request.RecoveryPassword!, cancellationToken);
            vaultOpened?.Invoke();
            return BrokerResponse.Ok(request.RequestId,
                status: await coordinator.GetStatusAsync(cancellationToken));
        }
        finally
        {
            System.Security.Cryptography.CryptographicOperations.ZeroMemory(signature);
            System.Security.Cryptography.CryptographicOperations.ZeroMemory(publicKey);
        }
    }

    private async Task<BrokerResponse> CompleteRecoveryRepairAsync(BrokerRequest request,
        CancellationToken cancellationToken)
    {
        Require(request.ChallengeId, "challengeId");
        Require(request.SignatureBase64, "signatureBase64");
        Require(request.RecoveryPassword, "recoveryPassword");
        Require(request.HelloPublicKeyBase64, "helloPublicKeyBase64");
        Require(request.RecoveryDeliveryId, "recoveryDeliveryId");
        if (request.SizeMb is not null)
            throw InvalidRequest("The pending-recovery repair request has invalid fields.");
        var signature = DecodeSignature(request.SignatureBase64!);
        var publicKey = DecodePublicKey(request.HelloPublicKeyBase64!);
        try
        {
            await coordinator.CompletePendingRecoveryRepairAsync(request.ChallengeId!,
                signature, publicKey, request.RecoveryPassword!,
                request.RecoveryDeliveryId!, cancellationToken);
            vaultOpened?.Invoke();
            return BrokerResponse.Ok(request.RequestId,
                status: await coordinator.GetStatusAsync(cancellationToken));
        }
        finally
        {
            System.Security.Cryptography.CryptographicOperations.ZeroMemory(signature);
            System.Security.Cryptography.CryptographicOperations.ZeroMemory(publicKey);
        }
    }

    private static BrokerResponse NoArguments(BrokerRequest request, Func<Task<BrokerResponse>> action) =>
        NoArgumentsAsync(request, action).GetAwaiter().GetResult();

    private static async Task<BrokerResponse> NoArgumentsAsync(BrokerRequest request, Func<Task<BrokerResponse>> action)
    {
        if (request.SizeMb is not null || request.ChallengeId is not null
            || request.SignatureBase64 is not null || request.RecoveryPassword is not null
            || request.HelloPublicKeyBase64 is not null || request.RecoveryDeliveryId is not null)
            throw InvalidRequest("This command does not accept additional fields.");
        return await action();
    }

    private static void ValidateEnvelope([NotNull] BrokerRequest? request)
    {
        if (request is null) throw InvalidRequest("The broker request is missing.");
        if (request.RequestId is null || request.RequestId.Length != 32
            || !Guid.TryParseExact(request.RequestId, "N", out _))
            throw InvalidRequest("The request ID is invalid.");
        if (string.IsNullOrEmpty(request.Command) || request.Command.Length > 32)
            throw InvalidRequest("The broker command is invalid.");
    }

    private static byte[] DecodeSignature(string value)
    {
        if (value.Length > 16_384) throw InvalidRequest("The Windows Hello signature is too large.");
        try
        {
            var bytes = Convert.FromBase64String(value);
            if (bytes.Length is < 128 or > 2048) throw InvalidRequest("The Windows Hello signature is invalid.");
            return bytes;
        }
        catch (FormatException) { throw InvalidRequest("The Windows Hello signature is invalid."); }
    }

    private static byte[] DecodePublicKey(string value)
    {
        if (value.Length > 8_192) throw InvalidRequest("The Windows Hello public key is too large.");
        try
        {
            var bytes = Convert.FromBase64String(value);
            if (!HelloSignatureVerifier.IsSupportedKey(bytes))
                throw InvalidRequest("The Windows Hello public key is invalid.");
            return bytes;
        }
        catch (FormatException) { throw InvalidRequest("The Windows Hello public key is invalid."); }
    }

    private static void Require(string? value, string name)
    {
        if (string.IsNullOrWhiteSpace(value)) throw InvalidRequest($"The {name} field is required.");
    }

    private static BrokerProtocolException InvalidRequest(string message) =>
        new(BrokerErrorCodes.InvalidRequest, message);
}
