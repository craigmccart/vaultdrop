using System.Buffers.Binary;
using System.Text.Json;
using System.Text.Json.Serialization;

namespace VaultDrop.Core.Broker;

/// <summary>One bounded, length-prefixed JSON message per local pipe connection.</summary>
public static class PipeJsonProtocol
{
    public const int MaximumPayloadBytes = 64 * 1024;

    private static readonly JsonSerializerOptions JsonOptions = new()
    {
        PropertyNamingPolicy = JsonNamingPolicy.CamelCase,
        PropertyNameCaseInsensitive = false,
        UnmappedMemberHandling = JsonUnmappedMemberHandling.Disallow,
        DefaultIgnoreCondition = JsonIgnoreCondition.WhenWritingNull,
        MaxDepth = 16,
    };

    public static async Task WriteAsync<T>(Stream stream, T value, CancellationToken cancellationToken = default)
    {
        var payload = JsonSerializer.SerializeToUtf8Bytes(value, JsonOptions);
        if (payload.Length is <= 0 or > MaximumPayloadBytes)
            throw InvalidRequest("The broker response is outside the allowed size.");

        var header = new byte[sizeof(int)];
        BinaryPrimitives.WriteInt32LittleEndian(header, payload.Length);
        await stream.WriteAsync(header, cancellationToken).ConfigureAwait(false);
        await stream.WriteAsync(payload, cancellationToken).ConfigureAwait(false);
        await stream.FlushAsync(cancellationToken).ConfigureAwait(false);
    }

    public static async Task<T> ReadAsync<T>(Stream stream, CancellationToken cancellationToken = default)
    {
        try
        {
            var header = new byte[sizeof(int)];
            await stream.ReadExactlyAsync(header, cancellationToken).ConfigureAwait(false);
            var length = BinaryPrimitives.ReadInt32LittleEndian(header);
            if (length is <= 0 or > MaximumPayloadBytes)
                throw InvalidRequest("The broker request is outside the allowed size.");

            var payload = GC.AllocateUninitializedArray<byte>(length);
            await stream.ReadExactlyAsync(payload, cancellationToken).ConfigureAwait(false);
            var value = JsonSerializer.Deserialize<T>(payload, JsonOptions);
            return value ?? throw InvalidRequest("The broker request was empty.");
        }
        catch (BrokerProtocolException) { throw; }
        catch (JsonException ex) { throw InvalidRequest("The broker request is not valid JSON.", ex); }
        catch (EndOfStreamException ex) { throw InvalidRequest("The broker request ended early.", ex); }
    }

    private static BrokerProtocolException InvalidRequest(string message, Exception? inner = null) =>
        new(BrokerErrorCodes.InvalidRequest, message, inner);
}
