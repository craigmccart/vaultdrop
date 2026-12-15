using VaultDrop.Core.Broker;
using Xunit;

namespace VaultDrop.Core.Tests.Broker;

public sealed class BrokerClientDeadlockTests
{
    /// <summary>
    /// Captures posted continuations but never runs them - exactly like a UI
    /// thread parked in a synchronous wait. If the pipe client captured this
    /// context, the blocking call below would hang forever, which is precisely
    /// how the app froze at startup whenever the broker service was stopped.
    /// </summary>
    private sealed class BlockingContext : SynchronizationContext
    {
        public int Posts;
        public override void Post(SendOrPostCallback d, object? state) => Interlocked.Increment(ref Posts);
        public override void Send(SendOrPostCallback d, object? state) => Interlocked.Increment(ref Posts);
    }

    [Fact]
    public void BlockingWaitOnPing_DoesNotDeadlock_WhenTheBrokerPipeIsAbsent()
    {
        var context = new BlockingContext();
        Exception? thrown = null;
        var done = new ManualResetEventSlim(false);

        var thread = new Thread(() =>
        {
            SynchronizationContext.SetSynchronizationContext(context);
            try
            {
                using var cancel = new CancellationTokenSource(TimeSpan.FromSeconds(3));
                // A pipe no server hosts, so ConnectAsync genuinely goes async -
                // the case that used to post its continuation back to this
                // blocked context and hang the whole app.
                new BrokerClient("VaultDrop.Broker.deadlock-test-" + Guid.NewGuid().ToString("N"))
                    .PingAsync(cancel.Token).GetAwaiter().GetResult();
            }
            catch (Exception ex) { thrown = ex; }
            finally { done.Set(); }
        }) { IsBackground = true };
        thread.Start();

        Assert.True(done.Wait(TimeSpan.FromSeconds(20)),
            "A synchronous wait on PingAsync deadlocked under a blocking SynchronizationContext.");
        Assert.NotNull(thrown); // it failed to connect rather than hanging
        Assert.Equal(0, context.Posts); // no continuation was captured by the blocked context
    }
}
