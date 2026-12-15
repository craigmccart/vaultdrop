using System.IO.Pipes;
using System.Collections.Concurrent;
using System.Security.Principal;
using VaultDrop.Core.Broker;

namespace VaultDrop.Broker;

internal sealed class BrokerPipeServer(string ownerSid, BrokerRequestDispatcher dispatcher)
{
    private const int MaximumInstances = 4;

    public async Task RunAsync(CancellationToken cancellationToken)
    {
        var active = new ConcurrentDictionary<int, Task>();
        using var clientSlots = new SemaphoreSlim(MaximumInstances, MaximumInstances);
        var nextClientId = 0;
        var firstInstance = true;
        try
        {
            while (!cancellationToken.IsCancellationRequested)
            {
                await clientSlots.WaitAsync(cancellationToken);
                NamedPipeServerStream? pipe = null;
                try
                {
                    pipe = CreatePipe(ownerSid, firstInstance);
                    firstInstance = false;
                    await pipe.WaitForConnectionAsync(cancellationToken);
                }
                catch
                {
                    pipe?.Dispose();
                    clientSlots.Release();
                    throw;
                }
                var task = HandleClientAsync(pipe, cancellationToken);
                var clientId = Interlocked.Increment(ref nextClientId);
                active.TryAdd(clientId, task);
                _ = task.ContinueWith(completed =>
                {
                    active.TryRemove(clientId, out var _);
                    clientSlots.Release();
                }, CancellationToken.None, TaskContinuationOptions.ExecuteSynchronously, TaskScheduler.Default);
            }
        }
        catch (OperationCanceledException) when (cancellationToken.IsCancellationRequested) { }
        finally { await Task.WhenAll(active.Values.ToArray()); }
    }

    private async Task HandleClientAsync(NamedPipeServerStream pipe, CancellationToken cancellationToken)
    {
        await using (pipe)
        {
            try
            {
                VerifyOwner(pipe, ownerSid);
                BrokerRequest request;
                using (var readTimeout = CancellationTokenSource.CreateLinkedTokenSource(cancellationToken))
                {
                    readTimeout.CancelAfter(TimeSpan.FromSeconds(15));
                    request = await PipeJsonProtocol.ReadAsync<BrokerRequest>(pipe, readTimeout.Token);
                }
                var response = await dispatcher.DispatchAsync(request, cancellationToken);
                await PipeJsonProtocol.WriteAsync(pipe, response, cancellationToken);
            }
            catch (OperationCanceledException) when (cancellationToken.IsCancellationRequested) { }
            catch (OperationCanceledException)
            {
                BrokerLog.Write("Rejected pipe request: request timed out");
            }
            catch (Exception ex)
            {
                // The log is SYSTEM-only, so recording the message is safe, and
                // a bare type name once cost an hour of guessing in the field.
                // FileNotFoundException carries the missing path separately.
                var detail = ex is FileNotFoundException fnf && fnf.FileName is not null
                    ? $"{ex.Message} [{fnf.FileName}]"
                    : ex.Message;
                BrokerLog.Write($"Rejected pipe request: {ex.GetType().Name}: {detail}");
                try
                {
                    await PipeJsonProtocol.WriteAsync(pipe,
                        BrokerResponse.Fail("", BrokerErrorCodes.InvalidRequest, "The broker request was rejected."),
                        CancellationToken.None);
                }
                catch { }
            }
        }
    }

    private static NamedPipeServerStream CreatePipe(string sidValue, bool firstInstance) =>
        BrokerPipeServerStreamFactory.Create(
            BrokerEndpoint.PipeName, sidValue, MaximumInstances, firstInstance);

    private static void VerifyOwner(NamedPipeServerStream pipe, string expectedSid)
    {
        string? actualSid = null;
        pipe.RunAsClient(() => actualSid = WindowsIdentity.GetCurrent(true)?.User?.Value);
        if (!string.Equals(actualSid, expectedSid, StringComparison.Ordinal))
            throw new UnauthorizedAccessException("The pipe client is not the configured Windows owner.");
    }

}
