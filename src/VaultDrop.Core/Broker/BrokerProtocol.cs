using VaultDrop.Core.Engine;

namespace VaultDrop.Core.Broker;

public static class BrokerCommands
{
    public const string Ping = "ping";
    public const string Status = "status";
    public const string BeginCreate = "begin-create";
    public const string CompleteCreate = "complete-create";
    public const string BeginRecoveryAck = "begin-recovery-ack";
    public const string CompleteRecoveryAck = "complete-recovery-ack";
    public const string BeginEnrolExisting = "begin-enrol-existing";
    public const string CompleteEnrolExisting = "complete-enrol-existing";
    public const string BeginUnlock = "begin-unlock";
    public const string CompleteUnlock = "complete-unlock";
    public const string RecoveryUnlock = "recovery-unlock";
    public const string BeginReenrol = "begin-reenrol";
    public const string CompleteReenrol = "complete-reenrol";
    public const string BeginRecoveryRepair = "begin-recovery-repair";
    public const string CompleteRecoveryRepair = "complete-recovery-repair";
    public const string Lock = "lock";
    public const string Heartbeat = "heartbeat";
}

public sealed record BrokerRequest
{
    public string RequestId { get; init; } = "";
    public string Command { get; init; } = "";
    public int? SizeMb { get; init; }
    public string? ChallengeId { get; init; }
    public string? SignatureBase64 { get; init; }
    public string? RecoveryPassword { get; init; }
    public string? HelloPublicKeyBase64 { get; init; }
    public string? RecoveryDeliveryId { get; init; }
}

public sealed record BrokerResponse
{
    public string RequestId { get; init; } = "";
    public bool Success { get; init; }
    public string? ErrorCode { get; init; }
    public string? Message { get; init; }
    public BrokerChallenge? Challenge { get; init; }
    public VaultStatus? Status { get; init; }
    public CreateVaultResult? CreateResult { get; init; }

    public static BrokerResponse Ok(string requestId, BrokerChallenge? challenge = null,
        VaultStatus? status = null, CreateVaultResult? createResult = null) => new()
        {
            RequestId = requestId,
            Success = true,
            Challenge = challenge,
            Status = status,
            CreateResult = createResult,
        };

    public static BrokerResponse Fail(string requestId, string code, string message) => new()
    {
        RequestId = requestId,
        Success = false,
        ErrorCode = code,
        Message = message,
    };
}
