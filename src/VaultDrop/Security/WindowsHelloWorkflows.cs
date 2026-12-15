using System.Security.Cryptography;
using System.Windows;
using VaultDrop.Core.Broker;
using VaultDrop.Core.Engine;

namespace VaultDrop.Security;

/// <summary>
/// Client-side recovery transaction. The recovery key is proven before the
/// inactive Hello slot is created, and a failed broker commit cancels it.
/// </summary>
public sealed class RecoveryReenrolmentWorkflow(
    IVaultBrokerClient broker,
    IWindowsHelloCredential hello)
{
    public async Task<VaultStatus> RunAsync(Window owner, string recoveryPassword,
        CancellationToken cancellationToken = default)
        => await RunCoreAsync(owner, recoveryPassword, null, cancellationToken);

    public async Task<VaultStatus> RepairPendingRecoveryAsync(Window owner,
        string recoveryPassword, string recoveryDeliveryId,
        CancellationToken cancellationToken = default)
        => await RunCoreAsync(owner, recoveryPassword, recoveryDeliveryId,
            cancellationToken);

    private async Task<VaultStatus> RunCoreAsync(Window owner, string recoveryPassword,
        string? pendingRecoveryDeliveryId, CancellationToken cancellationToken)
    {
        // Prove recovery before changing Windows Hello, then close the vault
        // before the human PIN prompt. An open vault has a short broker lease;
        // waiting at that prompt would otherwise let the watchdog cancel the
        // re-enrolment. The final broker commit proves recovery again.
        var vaultMayBeOpen = true;
        PreparedWindowsHelloCredential? pending = null;
        var brokerCommitted = false;
        var brokerCommitAttempted = false;
        try
        {
            _ = await broker.UnlockWithRecoveryAsync(recoveryPassword, cancellationToken);
            var closed = await broker.LockAsync(CancellationToken.None);
            if (closed.State != VaultState.Locked)
                throw new BrokerClientException(BrokerErrorCodes.OperationFailed,
                    "The broker could not verify that the vault was closed before Windows Hello recovery.");
            vaultMayBeOpen = false;

            pending = await hello.PrepareReplacementAsync(owner);
            var challenge = pendingRecoveryDeliveryId is null
                ? await broker.BeginReenrolAsync(cancellationToken)
                : await broker.BeginPendingRecoveryRepairAsync(cancellationToken);
            var payload = Convert.FromBase64String(challenge.PayloadBase64);
            byte[]? signature = null;
            try
            {
                signature = await hello.SignAsync(owner, payload, pending.Slot);
                if (signature is null)
                    throw new WindowsHelloException(
                        "Windows Hello re-enrolment was cancelled. The saved recovery key is unchanged.");

                brokerCommitAttempted = true;
                vaultMayBeOpen = true;
                var status = pendingRecoveryDeliveryId is null
                    ? await broker.CompleteRecoveryReenrolAsync(challenge.Id,
                        signature, pending.PublicKey, recoveryPassword, cancellationToken)
                    : await broker.CompletePendingRecoveryRepairAsync(challenge.Id,
                        signature, pending.PublicKey, recoveryPassword,
                        pendingRecoveryDeliveryId, cancellationToken);
                brokerCommitted = true;
                await hello.CommitReplacementAsync(pending);
                return status;
            }
            finally
            {
                CryptographicOperations.ZeroMemory(payload);
                if (signature is not null) CryptographicOperations.ZeroMemory(signature);
            }
        }
        catch
        {
            if (pending is not null && !brokerCommitted && !brokerCommitAttempted)
            {
                try { await hello.CancelReplacementAsync(pending); }
                catch (WindowsHelloException)
                {
                    // The marker still records both slots. The next unlock tries
                    // both and reconciles whichever key the broker accepted.
                }
            }
            if (vaultMayBeOpen && !brokerCommitted)
            {
                try { _ = await broker.LockAsync(CancellationToken.None); }
                catch (BrokerClientException)
                {
                    // Preserve the original recovery error. The service-side
                    // watchdog independently fail-locks an abandoned lease.
                }
            }
            throw;
        }
    }
}

/// <summary>
/// Tries both recorded slots only while a recovery transaction is incomplete.
/// A successful signature reconciles the marker and retires the unused slot.
/// </summary>
public sealed class WindowsHelloUnlockWorkflow(
    IVaultBrokerClient broker,
    IWindowsHelloCredential hello)
{
    public async Task<VaultStatus?> RunAsync(Window owner,
        CancellationToken cancellationToken = default)
    {
        BrokerClientException? rejectedCandidate = null;
        var candidates = hello.GetUnlockCandidates();

        for (var index = 0; index < candidates.Count; index++)
        {
            var slot = candidates[index];
            var challenge = await broker.BeginUnlockAsync(cancellationToken);
            var payload = Convert.FromBase64String(challenge.PayloadBase64);
            byte[]? signature = null;
            try
            {
                signature = await hello.SignAsync(owner, payload, slot);
                if (signature is null) return null;

                try
                {
                    var status = await broker.CompleteUnlockAsync(challenge.Id, signature,
                        cancellationToken);
                    await hello.ConfirmActiveAsync(slot);
                    return status;
                }
                catch (BrokerClientException ex) when (
                    ex.Code == BrokerErrorCodes.InvalidSignature && index + 1 < candidates.Count)
                {
                    rejectedCandidate = ex;
                }
            }
            catch (WindowsHelloException) when (
                signature is null && index + 1 < candidates.Count)
            {
                // A recorded pending slot can disappear if Windows rolls back
                // credential creation around a crash. The original slot is
                // still retained and is the safe fallback candidate.
            }
            finally
            {
                CryptographicOperations.ZeroMemory(payload);
                if (signature is not null) CryptographicOperations.ZeroMemory(signature);
            }
        }

        if (rejectedCandidate is not null) throw rejectedCandidate;
        throw new WindowsHelloException(
            "No enrolled Windows Hello credential could unlock this vault. Use the recovery key to re-enrol Hello.");
    }
}
