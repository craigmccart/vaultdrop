namespace VaultDrop.Core.Broker;

public static class BrokerErrorCodes
{
    public const string InvalidChallenge = "invalid_challenge";
    public const string ExpiredChallenge = "expired_challenge";
    public const string InvalidSignature = "invalid_signature";
    public const string InvalidRequest = "invalid_request";
    public const string NotConfigured = "not_configured";
    public const string OperationFailed = "operation_failed";
}

public class BrokerSecurityException(string code, string message) : Exception(message)
{
    public string Code { get; } = code;
}

public sealed class BrokerProtocolException(string code, string message, Exception? inner = null)
    : Exception(message, inner)
{
    public string Code { get; } = code;
}
