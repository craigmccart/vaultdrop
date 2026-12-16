using System.IO.Pipes;
using System.Security.Principal;
using VaultDrop.Core.Engine;

namespace VaultDrop.Core.Broker;

public interface IVaultBrokerClient
{
    Task PingAsync(CancellationToken cancellationToken = default);
    Task<VaultStatus> GetStatusAsync(CancellationToken cancellationToken = default);
    Task<BrokerChallenge> BeginCreateAsync(CancellationToken cancellationToken = default);
    Task<CreateVaultResult> CompleteCreateAsync(string challengeId, byte[] signature, int sizeMb,
        CancellationToken cancellationToken = default);
    Task<BrokerChallenge> BeginRecoveryAcknowledgementAsync(
        CancellationToken cancellationToken = default);
    Task AcknowledgeRecoveryAsync(string challengeId, byte[] signature,
        string recoveryDeliveryId, CancellationToken cancellationToken = default);
    Task<BrokerChallenge> BeginEnrolExistingAsync(CancellationToken cancellationToken = default);
    Task<VaultStatus> CompleteEnrolExistingAsync(string challengeId, byte[] signature,
        string recoveryPassword, CancellationToken cancellationToken = default);
    Task<BrokerChallenge> BeginUnlockAsync(CancellationToken cancellationToken = default);
    Task<VaultStatus> CompleteUnlockAsync(string challengeId, byte[] signature,
        CancellationToken cancellationToken = default);
    Task<VaultStatus> UnlockWithRecoveryAsync(string recoveryPassword,
        CancellationToken cancellationToken = default);
    Task<BrokerChallenge> BeginReenrolAsync(CancellationToken cancellationToken = default);
    Task<VaultStatus> CompleteRecoveryReenrolAsync(string challengeId, byte[] signature,
        byte[] newHelloPublicKey, string recoveryPassword, CancellationToken cancellationToken = default);
    Task<BrokerChallenge> BeginPendingRecoveryRepairAsync(
        CancellationToken cancellationToken = default);
    Task<VaultStatus> CompletePendingRecoveryRepairAsync(string challengeId,
        byte[] signature, byte[] newHelloPublicKey, string recoveryPassword,
        string recoveryDeliveryId, CancellationToken cancellationToken = default);
    Task<VaultStatus> LockAsync(CancellationToken cancellationToken = default);
    Task HeartbeatAsync(CancellationToken cancellationToken = default);
}

public sealed class BrokerClientException(string code, string message, Exception? inner = null)
    : Exception(message, inner)
{
    public string Code { get; } = code;
}

public sealed class BrokerClient : IVaultBrokerClient
{
    private readonly string _pipeName;
    private readonly IBrokerServerVerifier _serverVerifier;

    public BrokerClient(string pipeName = BrokerEndpoint.PipeName)
        : this(pipeName, WindowsBrokerServerVerifier.Instance) { }

    public BrokerClient(string pipeName, IBrokerServerVerifier serverVerifier)
    {
        ArgumentException.ThrowIfNullOrWhiteSpace(pipeName);
        _pipeName = pipeName;
        _serverVerifier = serverVerifier ?? throw new ArgumentNullException(nameof(serverVerifier));
    }

    public async Task PingAsync(CancellationToken cancellationToken = default) =>
        _ = await SendAsync(newRequest: New(BrokerCommands.Ping), cancellationToken).ConfigureAwait(false);

    public async Task<string?> ReadBuildAsync(CancellationToken cancellationToken = default) =>
        (await SendAsync(New(BrokerCommands.Ping), cancellationToken).ConfigureAwait(false)).Message;

    public async Task<VaultStatus> GetStatusAsync(CancellationToken cancellationToken = default) =>
        Require((await SendAsync(New(BrokerCommands.Status), cancellationToken).ConfigureAwait(false)).Status, "status");

    public async Task<BrokerChallenge> BeginCreateAsync(CancellationToken cancellationToken = default) =>
        Require((await SendAsync(New(BrokerCommands.BeginCreate), cancellationToken).ConfigureAwait(false)).Challenge, "challenge");

    public async Task<CreateVaultResult> CompleteCreateAsync(string challengeId, byte[] signature, int sizeMb,
        CancellationToken cancellationToken = default)
    {
        var response = await SendAsync(New(BrokerCommands.CompleteCreate) with
        {
            ChallengeId = challengeId,
            SignatureBase64 = Convert.ToBase64String(signature),
            SizeMb = sizeMb,
        }, cancellationToken, TimeSpan.FromMinutes(20)).ConfigureAwait(false);
        return Require(response.CreateResult, "create result");
    }

    public async Task<BrokerChallenge> BeginRecoveryAcknowledgementAsync(
        CancellationToken cancellationToken = default) =>
        Require((await SendAsync(New(BrokerCommands.BeginRecoveryAck), cancellationToken).ConfigureAwait(false)).Challenge,
            "challenge");

    public async Task AcknowledgeRecoveryAsync(string challengeId, byte[] signature,
        string recoveryDeliveryId, CancellationToken cancellationToken = default)
    {
        _ = await SendAsync(New(BrokerCommands.CompleteRecoveryAck) with
        {
            ChallengeId = challengeId,
            SignatureBase64 = Convert.ToBase64String(signature),
            RecoveryDeliveryId = recoveryDeliveryId,
        }, cancellationToken).ConfigureAwait(false);
    }

    public async Task<BrokerChallenge> BeginEnrolExistingAsync(CancellationToken cancellationToken = default) =>
        Require((await SendAsync(New(BrokerCommands.BeginEnrolExisting), cancellationToken).ConfigureAwait(false)).Challenge, "challenge");

    public async Task<VaultStatus> CompleteEnrolExistingAsync(string challengeId, byte[] signature,
        string recoveryPassword, CancellationToken cancellationToken = default)
    {
        var response = await SendAsync(New(BrokerCommands.CompleteEnrolExisting) with
        {
            ChallengeId = challengeId,
            SignatureBase64 = Convert.ToBase64String(signature),
            RecoveryPassword = recoveryPassword,
        }, cancellationToken, TimeSpan.FromMinutes(5)).ConfigureAwait(false);
        return Require(response.Status, "status");
    }

    public async Task<BrokerChallenge> BeginUnlockAsync(CancellationToken cancellationToken = default) =>
        Require((await SendAsync(New(BrokerCommands.BeginUnlock), cancellationToken).ConfigureAwait(false)).Challenge, "challenge");

    public async Task<VaultStatus> CompleteUnlockAsync(string challengeId, byte[] signature,
        CancellationToken cancellationToken = default)
    {
        var response = await SendAsync(New(BrokerCommands.CompleteUnlock) with
        {
            ChallengeId = challengeId,
            SignatureBase64 = Convert.ToBase64String(signature),
        }, cancellationToken, TimeSpan.FromMinutes(2)).ConfigureAwait(false);
        return Require(response.Status, "status");
    }

    public async Task<VaultStatus> UnlockWithRecoveryAsync(string recoveryPassword,
        CancellationToken cancellationToken = default)
    {
        var response = await SendAsync(New(BrokerCommands.RecoveryUnlock) with
        {
            RecoveryPassword = recoveryPassword,
        }, cancellationToken, TimeSpan.FromMinutes(2)).ConfigureAwait(false);
        return Require(response.Status, "status");
    }

    public async Task<BrokerChallenge> BeginReenrolAsync(CancellationToken cancellationToken = default) =>
        Require((await SendAsync(New(BrokerCommands.BeginReenrol), cancellationToken).ConfigureAwait(false)).Challenge, "challenge");

    public async Task<VaultStatus> CompleteRecoveryReenrolAsync(string challengeId, byte[] signature,
        byte[] newHelloPublicKey, string recoveryPassword, CancellationToken cancellationToken = default)
    {
        var response = await SendAsync(New(BrokerCommands.CompleteReenrol) with
        {
            ChallengeId = challengeId,
            SignatureBase64 = Convert.ToBase64String(signature),
            HelloPublicKeyBase64 = Convert.ToBase64String(newHelloPublicKey),
            RecoveryPassword = recoveryPassword,
        }, cancellationToken, TimeSpan.FromMinutes(2)).ConfigureAwait(false);
        return Require(response.Status, "status");
    }

    public async Task<BrokerChallenge> BeginPendingRecoveryRepairAsync(
        CancellationToken cancellationToken = default) =>
        Require((await SendAsync(New(BrokerCommands.BeginRecoveryRepair),
            cancellationToken).ConfigureAwait(false)).Challenge, "challenge");

    public async Task<VaultStatus> CompletePendingRecoveryRepairAsync(string challengeId,
        byte[] signature, byte[] newHelloPublicKey, string recoveryPassword,
        string recoveryDeliveryId, CancellationToken cancellationToken = default)
    {
        var response = await SendAsync(New(BrokerCommands.CompleteRecoveryRepair) with
        {
            ChallengeId = challengeId,
            SignatureBase64 = Convert.ToBase64String(signature),
            HelloPublicKeyBase64 = Convert.ToBase64String(newHelloPublicKey),
            RecoveryPassword = recoveryPassword,
            RecoveryDeliveryId = recoveryDeliveryId,
        }, cancellationToken, TimeSpan.FromMinutes(2)).ConfigureAwait(false);
        return Require(response.Status, "status");
    }

    public async Task<VaultStatus> LockAsync(CancellationToken cancellationToken = default) =>
        Require((await SendAsync(New(BrokerCommands.Lock), cancellationToken,
            TimeSpan.FromMinutes(2)).ConfigureAwait(false)).Status, "status");

    public async Task HeartbeatAsync(CancellationToken cancellationToken = default) =>
        _ = await SendAsync(New(BrokerCommands.Heartbeat), cancellationToken).ConfigureAwait(false);

    private async Task<BrokerResponse> SendAsync(BrokerRequest newRequest,
        CancellationToken cancellationToken, TimeSpan? operationTimeout = null)
    {
        try
        {
            await using var pipe = new NamedPipeClientStream(".", _pipeName, PipeDirection.InOut,
                PipeOptions.Asynchronous | PipeOptions.WriteThrough, TokenImpersonationLevel.Identification);
            using (var connectTimeout = CancellationTokenSource.CreateLinkedTokenSource(cancellationToken))
            {
                connectTimeout.CancelAfter(TimeSpan.FromSeconds(10));
                await pipe.ConnectAsync(connectTimeout.Token).ConfigureAwait(false);
            }
            _serverVerifier.Verify(pipe);
            using var operation = CancellationTokenSource.CreateLinkedTokenSource(cancellationToken);
            operation.CancelAfter(operationTimeout ?? TimeSpan.FromSeconds(15));
            await PipeJsonProtocol.WriteAsync(pipe, newRequest, operation.Token).ConfigureAwait(false);
            var response = await PipeJsonProtocol.ReadAsync<BrokerResponse>(pipe, operation.Token).ConfigureAwait(false);
            if (!string.Equals(response.RequestId, newRequest.RequestId, StringComparison.Ordinal))
                throw new BrokerClientException(BrokerErrorCodes.InvalidRequest,
                    "The unlock broker returned a mismatched response.");
            if (!response.Success)
                throw new BrokerClientException(response.ErrorCode ?? BrokerErrorCodes.OperationFailed,
                    response.Message ?? "The unlock broker rejected the request.");
            return response;
        }
        catch (BrokerClientException) { throw; }
        catch (OperationCanceledException) when (cancellationToken.IsCancellationRequested) { throw; }
        catch (OperationCanceledException ex)
        {
            throw new BrokerClientException(BrokerErrorCodes.OperationFailed,
                "The local unlock broker did not finish in time.", ex);
        }
        catch (Exception ex)
        {
            throw new BrokerClientException(BrokerErrorCodes.OperationFailed,
                "VaultDrop could not reach its local unlock broker.", ex);
        }
    }

    private static BrokerRequest New(string command) => new()
    {
        RequestId = Guid.NewGuid().ToString("N"),
        Command = command,
    };

    private static T Require<T>(T? value, string field) where T : class =>
        value ?? throw new BrokerClientException(BrokerErrorCodes.InvalidRequest,
            $"The unlock broker response did not contain {field}.");
}
