using System.Security.Cryptography;
using System.Text;
using System.Text.RegularExpressions;
using VaultDrop.Core.Engine;

namespace VaultDrop.Core.Broker;

/// <summary>
/// Security-critical coordinator. It consumes Hello challenges before verifying
/// them, unwraps the BitLocker secret only after verification, and never returns it.
/// </summary>
public sealed partial class BrokerCoordinator
{
    private readonly IBrokerSettingsStore _settingsStore;
    private readonly ISecretProtector _protector;
    private readonly IBrokerVaultPlatform _vault;
    private readonly ChallengeStore _challenges;
    private readonly SemaphoreSlim _operationGate = new(1, 1);

    public BrokerCoordinator(IBrokerSettingsStore settingsStore, ISecretProtector protector,
        IBrokerVaultPlatform vault, ChallengeStore? challenges = null)
    {
        _settingsStore = settingsStore;
        _protector = protector;
        _vault = vault;
        _challenges = challenges ?? new ChallengeStore();
        ValidateSettings(_settingsStore.Load());
    }

    public BrokerChallenge Begin(BrokerOperation operation,
        CancellationToken operationEpoch = default) =>
        _challenges.Issue(operation, operationEpoch);

    public Task<VaultStatus> GetStatusAsync(CancellationToken cancellationToken = default) =>
        _vault.GetStatusAsync(cancellationToken);

    public async Task<CreateVaultResult> CompleteCreateAsync(string challengeId, byte[] signature,
        int sizeMb, IProgress<string>? progress = null, CancellationToken cancellationToken = default)
    {
        VerifyAndConsume(challengeId, BrokerOperation.CreateVault, signature);
        if (sizeMb is < 128 or > 1_048_576)
            throw InvalidRequest("Vault size must be between 128 MB and 1 TB.");

        await _operationGate.WaitAsync(cancellationToken);
        byte[]? secret = null;
        char[]? secretChars = null;
        try
        {
            var settings = _settingsStore.Load();
            ValidateSettings(settings);
            if (settings.WrappedSecretBase64 is not null && !settings.Provisioning)
            {
                if (settings.PendingRecoveryDeliveryId is not null)
                    return ReadPendingRecovery(settings);
                if (settings.AcknowledgedRecoveryDeliveryId is not null)
                {
                    secret = Unwrap(settings);
                    return new CreateVaultResult(null,
                        settings.AcknowledgedRecoveryDeliveryId, settings.VhdPath,
                        RecoveryAcknowledged: true);
                }
                throw InvalidRequest("This vault has already been created.");
            }

            if (settings.WrappedSecretBase64 is null)
            {
                secret = GeneratePasswordBytes();
                settings = SaveBoundSecret(settings,
                    settings with
                    {
                        Provisioning = true,
                        DeviceProtectorId = null,
                        RetiredDeviceProtectorId = null,
                        PendingRecoveryBase64 = null,
                        PendingRecoveryDeliveryId = null,
                        AcknowledgedRecoveryDeliveryId = null,
                    }, secret);
            }
            else
            {
                secret = Unwrap(settings);
            }

            secretChars = ToSecretChars(secret);
            var status = await _vault.GetStatusAsync(cancellationToken);
            var created = status.State == VaultState.NoVault
                ? await _vault.CreateAsync(sizeMb, secretChars, progress, cancellationToken)
                : await _vault.ResumeCreateAsync(secretChars, cancellationToken);
            var recoveryPassword = NormaliseRecoveryPassword(created.RecoveryPassword);
            if (created.DeviceProtectorId is null
                || !Guid.TryParseExact(created.DeviceProtectorId, "B", out _))
                throw new VaultOperationException(
                    "BitLocker did not return the device protector created for this vault.",
                    "The provisioning result did not contain a valid protector identifier.");
            var deliveryId = Guid.NewGuid().ToString("N");
            _ = SaveCreatedVault(settings, settings with
            {
                Provisioning = false,
                DeviceProtectorId = created.DeviceProtectorId,
                PendingRecoveryDeliveryId = deliveryId,
                AcknowledgedRecoveryDeliveryId = null,
            }, secret, recoveryPassword);
            return new CreateVaultResult(recoveryPassword, deliveryId, settings.VhdPath);
        }
        finally
        {
            if (secret is not null) CryptographicOperations.ZeroMemory(secret);
            if (secretChars is not null) Array.Clear(secretChars);
            _operationGate.Release();
        }
    }

    public async Task CompleteRecoveryAcknowledgementAsync(string challengeId,
        byte[] signature, string recoveryDeliveryId,
        CancellationToken cancellationToken = default)
    {
        VerifyAndConsume(challengeId, BrokerOperation.AcknowledgeRecovery, signature);
        if (!Guid.TryParseExact(recoveryDeliveryId, "N", out _))
            throw InvalidRequest("The recovery delivery identifier is invalid.");

        await _operationGate.WaitAsync(cancellationToken);
        byte[]? secret = null;
        try
        {
            var settings = _settingsStore.Load();
            ValidateSettings(settings);
            if (string.Equals(settings.AcknowledgedRecoveryDeliveryId,
                    recoveryDeliveryId, StringComparison.Ordinal))
            {
                // Prove that the idempotent acknowledgement marker is part of
                // the protected settings, not a plaintext offline edit.
                secret = Unwrap(settings);
                return;
            }
            if (!string.Equals(settings.PendingRecoveryDeliveryId,
                    recoveryDeliveryId, StringComparison.Ordinal)
                || settings.PendingRecoveryBase64 is null)
                throw InvalidRequest("That recovery delivery is no longer pending.");

            secret = Unwrap(settings);
            var acknowledged = SaveBoundSecret(settings, settings with
            {
                PendingRecoveryBase64 = null,
                PendingRecoveryDeliveryId = null,
                AcknowledgedRecoveryDeliveryId = recoveryDeliveryId,
            }, secret);
            DeleteWrapped(settings.PendingRecoveryBase64);
            _ = acknowledged;
        }
        finally
        {
            if (secret is not null) CryptographicOperations.ZeroMemory(secret);
            _operationGate.Release();
        }
    }

    public async Task CompleteUnlockAsync(string challengeId, byte[] signature,
        CancellationToken cancellationToken = default)
    {
        VerifyAndConsume(challengeId, BrokerOperation.UnlockVault, signature);
        await _operationGate.WaitAsync(cancellationToken);
        byte[]? secret = null;
        char[]? secretChars = null;
        try
        {
            var settings = _settingsStore.Load();
            if (settings.Provisioning || settings.PendingRecoveryDeliveryId is not null
                || string.IsNullOrEmpty(settings.WrappedSecretBase64))
                throw new BrokerProtocolException(BrokerErrorCodes.NotConfigured,
                    "VaultDrop has not finished saving and acknowledging its recovery key.");
            secret = Unwrap(settings);
            secretChars = ToSecretChars(secret);
            await _vault.UnlockAsync(secretChars, cancellationToken);
            await CleanupRetiredProtectorAsync(settings, secret, cancellationToken);
        }
        finally
        {
            if (secret is not null) CryptographicOperations.ZeroMemory(secret);
            if (secretChars is not null) Array.Clear(secretChars);
            _operationGate.Release();
        }
    }

    public async Task CompleteEnrolExistingAsync(string challengeId, byte[] signature,
        string recoveryPassword, CancellationToken cancellationToken = default)
    {
        VerifyAndConsume(challengeId, BrokerOperation.EnrolExistingVault, signature);
        var normalised = NormaliseRecoveryPassword(recoveryPassword);
        await _operationGate.WaitAsync(cancellationToken);
        byte[]? secret = null;
        char[]? secretChars = null;
        try
        {
            var settings = _settingsStore.Load();
            ValidateSettings(settings);
            var retryingProvisioning = settings.WrappedSecretBase64 is not null
                && settings.Provisioning;
            if (settings.WrappedSecretBase64 is not null && !settings.Provisioning)
            {
                if (settings.PendingRecoveryDeliveryId is not null)
                    throw InvalidRequest(
                        "Save and acknowledge the pending recovery key before completing device enrolment.");
                secret = Unwrap(settings);
                secretChars = ToSecretChars(secret);
                await _vault.VerifyExistingEnrolmentAsync(
                    normalised, secretChars, cancellationToken);
                return;
            }

            if (settings.WrappedSecretBase64 is null)
            {
                secret = DeviceSecretEnvelope.GenerateExternalKeyEnvelopeBytes();
                settings = SaveBoundSecret(settings,
                    settings with { Provisioning = true }, secret);
            }
            else
            {
                secret = Unwrap(settings);
            }

            secretChars = ToSecretChars(secret);
            if (retryingProvisioning)
            {
                // Ensure is idempotent: the WMI script resolves the full
                // non-secret key fingerprint before adding anything. This
                // avoids guessing which provider error might mean "not added".
                var ensuredProtectorId = await _vault.EnrolExistingAsync(
                    normalised, secretChars, cancellationToken);
                var verifiedProtectorId = await _vault.VerifyExistingEnrolmentAsync(
                    normalised, secretChars, cancellationToken);
                if (!string.Equals(ensuredProtectorId, verifiedProtectorId,
                        StringComparison.OrdinalIgnoreCase)
                    || !Guid.TryParseExact(ensuredProtectorId, "B", out _))
                    throw new VaultOperationException(
                        "VaultDrop could not prove this PC's resumed device protector.",
                        "The ensured and verified external-key protector IDs did not match.");
                _ = SaveBoundSecret(settings,
                    settings with
                    {
                        DeviceProtectorId = ensuredProtectorId,
                        Provisioning = false,
                    }, secret);
                return;
            }

            var deviceProtectorId = await _vault.EnrolExistingAsync(
                normalised, secretChars, cancellationToken);
            var provedProtectorId = await _vault.VerifyExistingEnrolmentAsync(
                normalised, secretChars, cancellationToken);
            if (!string.Equals(deviceProtectorId, provedProtectorId,
                    StringComparison.OrdinalIgnoreCase))
                throw new VaultOperationException(
                    "VaultDrop could not prove the new device protector.",
                    "The enrolled and verified external-key protector IDs did not match.");
            _ = SaveBoundSecret(settings, settings with
            {
                DeviceProtectorId = deviceProtectorId,
                Provisioning = false,
            }, secret);
        }
        finally
        {
            if (secret is not null) CryptographicOperations.ZeroMemory(secret);
            if (secretChars is not null) Array.Clear(secretChars);
            _operationGate.Release();
        }
    }

    public async Task UnlockWithRecoveryAsync(string recoveryPassword,
        CancellationToken cancellationToken = default)
    {
        var normalised = NormaliseRecoveryPassword(recoveryPassword);
        await _operationGate.WaitAsync(cancellationToken);
        try { await _vault.UnlockWithRecoveryAsync(normalised, cancellationToken); }
        finally { _operationGate.Release(); }
    }

    public async Task CompleteRecoveryReenrolAsync(string challengeId, byte[] signature,
        byte[] newHelloPublicKey, string recoveryPassword,
        CancellationToken cancellationToken = default)
    {
        VerifyAndConsumeWithKey(challengeId, BrokerOperation.ReenrolWindowsHello,
            signature, newHelloPublicKey);
        var normalised = NormaliseRecoveryPassword(recoveryPassword);
        await _operationGate.WaitAsync(cancellationToken);
        try
        {
            var settings = _settingsStore.Load();
            ValidateSettings(settings);
            if (settings.PendingRecoveryDeliveryId is not null)
                throw InvalidRequest("Save and acknowledge the pending recovery key before re-enrolling Windows Hello.");
            if (settings.PendingReenrolSecretBase64 is null
                && !settings.Provisioning
                && settings.WrappedSecretBase64 is not null
                && ConfiguredHelloKeyMatches(settings, newHelloPublicKey))
            {
                // The final settings commit may have succeeded before its
                // response was lost. Recovery plus the same freshly signed
                // Hello key proves the committed transaction idempotently.
                await VerifyCommittedPendingRecoveryRepairLockedAsync(
                    settings, normalised, cancellationToken);
                return;
            }
            await CompleteRecoveryReenrolLockedAsync(settings, newHelloPublicKey,
                normalised, pendingRecoveryDeliveryId: null, cancellationToken);
        }
        finally { _operationGate.Release(); }
    }

    public async Task CompletePendingRecoveryRepairAsync(string challengeId,
        byte[] signature, byte[] newHelloPublicKey, string recoveryPassword,
        string recoveryDeliveryId, CancellationToken cancellationToken = default)
    {
        VerifyAndConsumeWithKey(challengeId, BrokerOperation.RepairPendingRecovery,
            signature, newHelloPublicKey);
        var normalised = NormaliseRecoveryPassword(recoveryPassword);
        if (!Guid.TryParseExact(recoveryDeliveryId, "N", out _))
            throw InvalidRequest("The recovery delivery identifier is invalid.");

        await _operationGate.WaitAsync(cancellationToken);
        try
        {
            var settings = _settingsStore.Load();
            ValidateSettings(settings);
            if (string.Equals(settings.AcknowledgedRecoveryDeliveryId,
                    recoveryDeliveryId, StringComparison.Ordinal)
                && settings.PendingRecoveryDeliveryId is null
                && settings.PendingRecoveryBase64 is null)
            {
                if (ConfiguredHelloKeyMatches(settings, newHelloPublicKey))
                {
                    await VerifyCommittedPendingRecoveryRepairLockedAsync(settings,
                        normalised, cancellationToken);
                }
                else
                {
                    // The original acknowledgement may have committed before
                    // its response was lost, while the old Hello key was later
                    // reset. Recovery plus this freshly signed key authorises a
                    // normal re-enrolment without the already-retired raw blob.
                    await CompleteRecoveryReenrolLockedAsync(settings,
                        newHelloPublicKey, normalised,
                        pendingRecoveryDeliveryId: null, cancellationToken);
                }
                return;
            }
            if (!string.Equals(settings.PendingRecoveryDeliveryId,
                    recoveryDeliveryId, StringComparison.Ordinal)
                || settings.PendingRecoveryBase64 is null)
                throw InvalidRequest("That recovery delivery is no longer pending.");
            await CompleteRecoveryReenrolLockedAsync(settings, newHelloPublicKey,
                normalised, recoveryDeliveryId, cancellationToken);
        }
        finally { _operationGate.Release(); }
    }

    public async Task LockAsync(CancellationToken cancellationToken = default)
    {
        await _operationGate.WaitAsync(cancellationToken);
        try { await _vault.LockAsync(cancellationToken); }
        finally { _operationGate.Release(); }
    }

    private void VerifyAndConsume(string challengeId, BrokerOperation operation, ReadOnlySpan<byte> signature)
    {
        var settings = _settingsStore.Load();
        byte[] publicKey;
        try { publicKey = Convert.FromBase64String(settings.HelloPublicKeyBase64); }
        catch (FormatException) { throw NotConfigured(); }
        try { VerifyAndConsumeWithKey(challengeId, operation, signature, publicKey); }
        finally { CryptographicOperations.ZeroMemory(publicKey); }
    }

    private void VerifyAndConsumeWithKey(string challengeId, BrokerOperation operation,
        ReadOnlySpan<byte> signature, ReadOnlySpan<byte> publicKey)
    {
        var payload = _challenges.Consume(challengeId, operation);
        try
        {
            if (!HelloSignatureVerifier.IsSupportedKey(publicKey)
                || !HelloSignatureVerifier.Verify(publicKey, payload, signature))
                throw new BrokerSecurityException(BrokerErrorCodes.InvalidSignature,
                    "Windows Hello did not approve this request. Try again.");
        }
        finally { CryptographicOperations.ZeroMemory(payload); }
    }

    private byte[] Wrap(ReadOnlySpan<byte> secret, BrokerSettings settings)
    {
        var payload = BrokerSecretPayload.Create(secret, settings);
        try { return _protector.Protect(payload); }
        finally { CryptographicOperations.ZeroMemory(payload); }
    }

    private void DeleteWrapped(string? wrappedBase64)
    {
        if (string.IsNullOrWhiteSpace(wrappedBase64)) return;
        byte[] wrapped;
        try { wrapped = Convert.FromBase64String(wrappedBase64); }
        catch (FormatException) { return; }
        try { _protector.Delete(wrapped); }
        catch (CryptographicException) { }
        finally { CryptographicOperations.ZeroMemory(wrapped); }
    }

    private BrokerSettings SavePendingReenrolSecret(BrokerSettings previousSettings,
        ReadOnlySpan<byte> newHelloPublicKey, string? recoveryDeliveryId,
        ReadOnlySpan<byte> secret)
    {
        var pending = previousSettings with
        {
            PendingReenrolHelloPublicKeyBase64 = Convert.ToBase64String(newHelloPublicKey),
            PendingReenrolRecoveryDeliveryId = recoveryDeliveryId,
        };
        var wrapped = Wrap(secret, PendingReenrolBinding(pending));
        var committed = false;
        try
        {
            var saved = pending with
            {
                PendingReenrolSecretBase64 = Convert.ToBase64String(wrapped),
            };
            ValidateSettings(saved);
            _settingsStore.Save(saved);
            committed = true;
            DeleteWrapped(previousSettings.PendingReenrolSecretBase64);
            return saved;
        }
        finally
        {
            if (!committed) TryDeleteProtected(wrapped);
            CryptographicOperations.ZeroMemory(wrapped);
        }
    }

    private byte[] UnwrapPendingReenrol(BrokerSettings settings)
    {
        byte[] wrapped;
        try { wrapped = Convert.FromBase64String(settings.PendingReenrolSecretBase64 ?? string.Empty); }
        catch (FormatException) { throw NotConfigured(); }
        byte[]? payload = null;
        try
        {
            payload = _protector.Unprotect(wrapped);
            return BrokerSecretPayload.Open(payload, PendingReenrolBinding(settings));
        }
        catch (CryptographicException)
        {
            throw NotConfigured();
        }
        finally
        {
            CryptographicOperations.ZeroMemory(wrapped);
            if (payload is not null) CryptographicOperations.ZeroMemory(payload);
        }
    }

    private static BrokerSettings PendingReenrolBinding(BrokerSettings settings) =>
        settings with
        {
            HelloPublicKeyBase64 = settings.PendingReenrolHelloPublicKeyBase64
                ?? throw NotConfigured(),
            Provisioning = true,
        };

    private BrokerSettings SaveBoundSecret(BrokerSettings previousSettings,
        BrokerSettings updatedSettings, ReadOnlySpan<byte> secret)
    {
        ValidateSettings(updatedSettings);
        var wrapped = Wrap(secret, updatedSettings);
        try
        {
            var saved = updatedSettings with
            {
                WrappedSecretBase64 = Convert.ToBase64String(wrapped),
            };
            try { _settingsStore.Save(saved); }
            catch
            {
                try { _protector.Delete(wrapped); } catch (CryptographicException) { }
                throw;
            }
            DeleteWrapped(previousSettings.WrappedSecretBase64);
            return saved;
        }
        finally { CryptographicOperations.ZeroMemory(wrapped); }
    }

    private BrokerSettings SaveCreatedVault(BrokerSettings previousSettings,
        BrokerSettings updatedSettings, ReadOnlySpan<byte> secret, string recoveryPassword)
    {
        byte[]? recoveryPayload = null;
        byte[]? wrappedRecovery = null;
        byte[]? wrappedSecret = null;
        var committed = false;
        try
        {
            recoveryPayload = BrokerRecoveryPayload.Create(recoveryPassword, updatedSettings);
            wrappedRecovery = _protector.Protect(recoveryPayload);
            var saved = updatedSettings with
            {
                PendingRecoveryBase64 = Convert.ToBase64String(wrappedRecovery),
            };
            ValidateSettings(saved);
            wrappedSecret = Wrap(secret, saved);
            saved = saved with
            {
                WrappedSecretBase64 = Convert.ToBase64String(wrappedSecret),
            };
            _settingsStore.Save(saved);
            committed = true;
            DeleteWrapped(previousSettings.WrappedSecretBase64);
            return saved;
        }
        finally
        {
            if (!committed)
            {
                TryDeleteProtected(wrappedSecret);
                TryDeleteProtected(wrappedRecovery);
            }
            if (recoveryPayload is not null) CryptographicOperations.ZeroMemory(recoveryPayload);
            if (wrappedRecovery is not null) CryptographicOperations.ZeroMemory(wrappedRecovery);
            if (wrappedSecret is not null) CryptographicOperations.ZeroMemory(wrappedSecret);
        }
    }

    private CreateVaultResult ReadPendingRecovery(BrokerSettings settings)
    {
        byte[]? secret = null;
        byte[]? wrappedRecovery = null;
        byte[]? recoveryPayload = null;
        try
        {
            secret = Unwrap(settings);
            try { wrappedRecovery = Convert.FromBase64String(settings.PendingRecoveryBase64!); }
            catch (FormatException) { throw NotConfigured(); }
            recoveryPayload = _protector.Unprotect(wrappedRecovery);
            var recovery = BrokerRecoveryPayload.Open(recoveryPayload, settings);
            return new CreateVaultResult(recovery, settings.PendingRecoveryDeliveryId,
                settings.VhdPath);
        }
        catch (CryptographicException) { throw NotConfigured(); }
        finally
        {
            if (secret is not null) CryptographicOperations.ZeroMemory(secret);
            if (wrappedRecovery is not null) CryptographicOperations.ZeroMemory(wrappedRecovery);
            if (recoveryPayload is not null) CryptographicOperations.ZeroMemory(recoveryPayload);
        }
    }

    private void TryDeleteProtected(byte[]? wrapped)
    {
        if (wrapped is null) return;
        try { _protector.Delete(wrapped); }
        catch (CryptographicException) { }
    }

    private async Task CleanupRetiredProtectorAsync(BrokerSettings settings,
        byte[] secret, CancellationToken cancellationToken)
    {
        if (string.IsNullOrWhiteSpace(settings.RetiredDeviceProtectorId)) return;
        try
        {
            await _vault.RemoveDeviceProtectorAsync(
                settings.RetiredDeviceProtectorId, cancellationToken);
            _ = SaveBoundSecret(settings,
                settings with { RetiredDeviceProtectorId = null }, secret);
        }
        catch (OperationCanceledException) when (cancellationToken.IsCancellationRequested) { throw; }
        catch
        {
            // The new protector is already committed and verified. Keep the
            // retired ID in settings so a later successful unlock can retry.
        }
    }

    private async Task CompleteRecoveryReenrolLockedAsync(BrokerSettings settings,
        byte[] newHelloPublicKey, string recoveryPassword,
        string? pendingRecoveryDeliveryId, CancellationToken cancellationToken)
    {
        var completed = false;
        var vaultWorkStarted = false;
        byte[]? secret = null;
        char[]? secretChars = null;
        var pendingRecoveryBlob = pendingRecoveryDeliveryId is null
            ? null
            : settings.PendingRecoveryBase64;
        try
        {
            if (settings.PendingReenrolSecretBase64 is null)
                settings = await ClearRetiredProtectorBeforeNewReenrolAsync(
                    settings, recoveryPassword, cancellationToken);

            var submittedHello = Convert.ToBase64String(newHelloPublicKey);
            var resuming = settings.PendingReenrolSecretBase64 is not null;
            if (resuming)
            {
                if (!string.Equals(settings.PendingReenrolHelloPublicKeyBase64,
                        submittedHello, StringComparison.Ordinal)
                    || !string.Equals(settings.PendingReenrolRecoveryDeliveryId,
                        pendingRecoveryDeliveryId, StringComparison.Ordinal))
                    throw InvalidRequest(
                        "Finish the pending Windows Hello re-enrolment with the same Hello key and recovery flow.");
                secret = UnwrapPendingReenrol(settings);
            }
            else
            {
                secret = DeviceSecretEnvelope.GenerateExternalKeyEnvelopeBytes();
                settings = SavePendingReenrolSecret(settings, newHelloPublicKey,
                    pendingRecoveryDeliveryId, secret);
            }
            secretChars = ToSecretChars(secret);

            // Recovery is the root of trust after either Hello or the TPM is
            // lost. The platform closes the vault before proving this key and
            // adding a fresh device protector.
            vaultWorkStarted = true;
            string deviceProtectorId;
            if (resuming)
            {
                deviceProtectorId = await _vault.EnrolExistingAsync(
                    recoveryPassword, secretChars, cancellationToken);
                var verified = await _vault.VerifyExistingEnrolmentAsync(
                    recoveryPassword, secretChars, cancellationToken);
                if (!string.Equals(deviceProtectorId, verified,
                        StringComparison.OrdinalIgnoreCase))
                    throw new VaultOperationException(
                        "VaultDrop could not prove the resumed device protector.",
                        "The ensured and verified external-key protector IDs did not match.");
            }
            else
            {
                deviceProtectorId = await _vault.EnrolExistingAsync(
                    recoveryPassword, secretChars, cancellationToken);
                var verified = await _vault.VerifyExistingEnrolmentAsync(
                    recoveryPassword, secretChars, cancellationToken);
                if (!string.Equals(deviceProtectorId, verified,
                        StringComparison.OrdinalIgnoreCase))
                    throw new VaultOperationException(
                        "VaultDrop could not prove the new device protector.",
                        "The enrolled and verified external-key protector IDs did not match.");
            }
            if (!Guid.TryParseExact(deviceProtectorId, "B", out _))
                throw new VaultOperationException(
                    "VaultDrop could not identify the new device protector.",
                    "The external-key proof returned an invalid protector ID.");
            var updatedSettings = settings with
            {
                HelloPublicKeyBase64 = submittedHello,
                DeviceProtectorId = deviceProtectorId,
                RetiredDeviceProtectorId = settings.DeviceProtectorId,
                PendingReenrolSecretBase64 = null,
                PendingReenrolHelloPublicKeyBase64 = null,
                PendingReenrolRecoveryDeliveryId = null,
                PendingRecoveryBase64 = pendingRecoveryDeliveryId is null
                    ? settings.PendingRecoveryBase64
                    : null,
                PendingRecoveryDeliveryId = pendingRecoveryDeliveryId is null
                    ? settings.PendingRecoveryDeliveryId
                    : null,
                AcknowledgedRecoveryDeliveryId = pendingRecoveryDeliveryId
                    ?? settings.AcknowledgedRecoveryDeliveryId,
                Provisioning = false,
            };

            // Prove the new protector before one atomic settings save switches
            // both the Hello binding and pending-recovery state. Old protected
            // blobs remain recoverable until that save has committed.
            await _vault.UnlockAsync(secretChars, cancellationToken);
            updatedSettings = SaveBoundSecret(settings, updatedSettings, secret);
            DeleteWrapped(settings.PendingReenrolSecretBase64);
            DeleteWrapped(pendingRecoveryBlob);
            await CleanupRetiredProtectorAsync(updatedSettings, secret, cancellationToken);
            completed = true;
        }
        finally
        {
            if (!completed && vaultWorkStarted)
                try { await _vault.LockAsync(CancellationToken.None); } catch { }
            if (secret is not null) CryptographicOperations.ZeroMemory(secret);
            if (secretChars is not null) Array.Clear(secretChars);
        }
    }

    private async Task<BrokerSettings> ClearRetiredProtectorBeforeNewReenrolAsync(
        BrokerSettings settings, string recoveryPassword,
        CancellationToken cancellationToken)
    {
        if (string.IsNullOrWhiteSpace(settings.RetiredDeviceProtectorId))
            return settings;

        byte[]? secret = null;
        char[]? secretChars = null;
        var vaultMayBeOpen = false;
        Exception? cleanupFailure = null;
        try
        {
            secret = Unwrap(settings);
            secretChars = ToSecretChars(secret);

            var verifiedProtectorId = await _vault.VerifyExistingEnrolmentAsync(
                recoveryPassword, secretChars, cancellationToken);
            if (verifiedProtectorId is null
                || !Guid.TryParseExact(verifiedProtectorId, "B", out _)
                || !string.Equals(verifiedProtectorId, settings.DeviceProtectorId,
                    StringComparison.OrdinalIgnoreCase))
                throw new VaultOperationException(
                    "VaultDrop could not prove the current device protector before rotating it again.",
                    "The verified external-key protector ID did not match the protected broker settings.");
            vaultMayBeOpen = true;
            await _vault.UnlockAsync(secretChars, cancellationToken);
            await _vault.RemoveDeviceProtectorAsync(
                settings.RetiredDeviceProtectorId, cancellationToken);

            return SaveBoundSecret(settings,
                settings with { RetiredDeviceProtectorId = null }, secret);
        }
        catch (Exception ex)
        {
            cleanupFailure = ex;
            throw;
        }
        finally
        {
            if (vaultMayBeOpen)
            {
                try { await _vault.LockAsync(CancellationToken.None); }
                catch when (cleanupFailure is not null)
                {
                    // Preserve the retirement failure. The dispatcher performs
                    // another verified fail-lock before accepting more work.
                }
            }
            if (secret is not null) CryptographicOperations.ZeroMemory(secret);
            if (secretChars is not null) Array.Clear(secretChars);
        }
    }

    private async Task VerifyCommittedPendingRecoveryRepairLockedAsync(
        BrokerSettings settings, string recoveryPassword,
        CancellationToken cancellationToken)
    {
        var completed = false;
        byte[]? secret = null;
        char[]? secretChars = null;
        try
        {
            secret = Unwrap(settings);
            secretChars = ToSecretChars(secret);

            // A response may be lost after the atomic settings commit. Re-prove
            // recovery and the already-committed device protector from the
            // platform's freshly closed state before reporting idempotent success.
            var verifiedProtectorId = await _vault.VerifyExistingEnrolmentAsync(
                recoveryPassword, secretChars, cancellationToken);
            if (verifiedProtectorId is null
                || !Guid.TryParseExact(verifiedProtectorId, "B", out _)
                || !string.Equals(verifiedProtectorId, settings.DeviceProtectorId,
                    StringComparison.OrdinalIgnoreCase))
                throw new VaultOperationException(
                    "VaultDrop could not prove the committed device protector.",
                    "The verified external-key protector ID did not match the protected broker settings.");
            await _vault.UnlockAsync(secretChars, cancellationToken);
            await CleanupRetiredProtectorAsync(settings, secret, cancellationToken);
            completed = true;
        }
        finally
        {
            if (!completed)
                try { await _vault.LockAsync(CancellationToken.None); } catch { }
            if (secret is not null) CryptographicOperations.ZeroMemory(secret);
            if (secretChars is not null) Array.Clear(secretChars);
        }
    }

    private static bool ConfiguredHelloKeyMatches(BrokerSettings settings,
        ReadOnlySpan<byte> submittedHelloPublicKey)
    {
        byte[] configuredHelloPublicKey;
        try { configuredHelloPublicKey = Convert.FromBase64String(settings.HelloPublicKeyBase64); }
        catch (FormatException) { throw NotConfigured(); }
        try
        {
            return CryptographicOperations.FixedTimeEquals(
                configuredHelloPublicKey, submittedHelloPublicKey);
        }
        finally { CryptographicOperations.ZeroMemory(configuredHelloPublicKey); }
    }

    private byte[] Unwrap(BrokerSettings settings)
    {
        byte[] wrapped;
        try { wrapped = Convert.FromBase64String(settings.WrappedSecretBase64 ?? string.Empty); }
        catch (FormatException) { throw NotConfigured(); }
        byte[]? payload = null;
        try
        {
            payload = _protector.Unprotect(wrapped);
            return BrokerSecretPayload.Open(payload, settings);
        }
        catch (CryptographicException)
        {
            throw NotConfigured();
        }
        finally
        {
            CryptographicOperations.ZeroMemory(wrapped);
            if (payload is not null) CryptographicOperations.ZeroMemory(payload);
        }
    }

    private static char[] ToSecretChars(byte[] bytes)
    {
        if (bytes.Length is < 48 or > 128 || bytes.Any(b => b is < 0x21 or > 0x7e))
            throw NotConfigured();
        return Encoding.ASCII.GetChars(bytes);
    }

    private static byte[] GeneratePasswordBytes()
    {
        const string hex = "0123456789ABCDEF";
        var random = RandomNumberGenerator.GetBytes(32);
        var password = new byte[random.Length * 2];
        try
        {
            for (var i = 0; i < random.Length; i++)
            {
                password[i * 2] = (byte)hex[random[i] >> 4];
                password[i * 2 + 1] = (byte)hex[random[i] & 0x0f];
            }
            return password;
        }
        finally { CryptographicOperations.ZeroMemory(random); }
    }

    private static string NormaliseRecoveryPassword(string input)
    {
        if (string.IsNullOrWhiteSpace(input)) throw InvalidRequest("Enter the 48-digit recovery key.");
        var digits = input.Replace("-", "", StringComparison.Ordinal)
            .Replace(" ", "", StringComparison.Ordinal);
        if (digits.Length != 48 || !digits.All(char.IsAsciiDigit))
            throw InvalidRequest("Enter the complete 48-digit recovery key.");
        return string.Join('-', Enumerable.Range(0, 8).Select(i => digits.Substring(i * 6, 6)));
    }

    private static void ValidateSettings(BrokerSettings settings)
    {
        if (settings.Version != 1 || !SidPattern().IsMatch(settings.OwnerSid)) throw NotConfigured();
        try { _ = VaultPathPolicy.Validate(settings.VhdPath); }
        catch (ArgumentException) { throw NotConfigured(); }
        var hasVolumeGuid = settings.VolumeGuidPath is not null;
        var hasRelativePath = settings.VolumeRelativePath is not null;
        if (hasVolumeGuid != hasRelativePath
            || (hasVolumeGuid && !VaultPathIdentity.IsValid(
                settings.VolumeGuidPath, settings.VolumeRelativePath)))
            throw NotConfigured();
        try
        {
            var key = Convert.FromBase64String(settings.HelloPublicKeyBase64);
            try { if (!HelloSignatureVerifier.IsSupportedKey(key)) throw NotConfigured(); }
            finally { CryptographicOperations.ZeroMemory(key); }
        }
        catch (FormatException) { throw NotConfigured(); }
        if (settings.DeviceProtectorId is not null
            && !Guid.TryParseExact(settings.DeviceProtectorId, "B", out _))
            throw NotConfigured();
        if (settings.RetiredDeviceProtectorId is not null
            && !Guid.TryParseExact(settings.RetiredDeviceProtectorId, "B", out _))
            throw NotConfigured();
        var hasPendingReenrolSecret = !string.IsNullOrWhiteSpace(
            settings.PendingReenrolSecretBase64);
        var hasPendingReenrolHello = !string.IsNullOrWhiteSpace(
            settings.PendingReenrolHelloPublicKeyBase64);
        if (hasPendingReenrolSecret != hasPendingReenrolHello
            || (hasPendingReenrolSecret && settings.Provisioning)
            || (settings.PendingReenrolRecoveryDeliveryId is not null
                && (!Guid.TryParseExact(settings.PendingReenrolRecoveryDeliveryId, "N", out _)
                    || !string.Equals(settings.PendingReenrolRecoveryDeliveryId,
                        settings.PendingRecoveryDeliveryId, StringComparison.Ordinal))))
            throw NotConfigured();
        if (hasPendingReenrolHello)
        {
            try
            {
                var pendingHello = Convert.FromBase64String(
                    settings.PendingReenrolHelloPublicKeyBase64!);
                try
                {
                    if (!HelloSignatureVerifier.IsSupportedKey(pendingHello))
                        throw NotConfigured();
                }
                finally { CryptographicOperations.ZeroMemory(pendingHello); }
            }
            catch (FormatException) { throw NotConfigured(); }
        }
        var hasPendingRecovery = !string.IsNullOrWhiteSpace(settings.PendingRecoveryBase64);
        var hasPendingId = settings.PendingRecoveryDeliveryId is not null;
        if (hasPendingRecovery != hasPendingId
            || (hasPendingId && !Guid.TryParseExact(settings.PendingRecoveryDeliveryId, "N", out _))
            || (settings.AcknowledgedRecoveryDeliveryId is not null
                && !Guid.TryParseExact(settings.AcknowledgedRecoveryDeliveryId, "N", out _))
            || (hasPendingId && settings.AcknowledgedRecoveryDeliveryId is not null)
            || (settings.Provisioning
                && (hasPendingId || settings.AcknowledgedRecoveryDeliveryId is not null)))
            throw NotConfigured();
    }

    [GeneratedRegex("^S-1-(?:[0-9]+-){1,14}[0-9]+$", RegexOptions.CultureInvariant)]
    private static partial Regex SidPattern();

    private static BrokerProtocolException InvalidRequest(string message) =>
        new(BrokerErrorCodes.InvalidRequest, message);

    private static BrokerProtocolException NotConfigured() =>
        new(BrokerErrorCodes.NotConfigured, "VaultDrop's unlock broker is not configured correctly.");
}
