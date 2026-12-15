using VaultDrop.Broker;

namespace VaultDrop.Core.Tests.Broker;

public sealed class BrokerRuntimeTests
{
    [Fact]
    public async Task OrdinaryWorkerShutdown_CompletesWithoutInventingAFatalFailure()
    {
        using var shutdown = new CancellationTokenSource();
        shutdown.Cancel();

        await BrokerRuntime.AwaitWorkersAsync(
            Task.CompletedTask, Task.CompletedTask,
            shutdown.Token, shutdown.Cancel);
    }

    [Fact]
    public async Task WorkerFault_PropagatesWhileSiblingIsStillRunning()
    {
        var sibling = new TaskCompletionSource(
            TaskCreationOptions.RunContinuationsAsynchronously);
        using var shutdown = new CancellationTokenSource();
        var injected = new IOException("injected pipe failure");

        var failure = await Assert.ThrowsAsync<InvalidOperationException>(() =>
            BrokerRuntime.AwaitWorkersAsync(
                Task.FromException(injected), sibling.Task,
                shutdown.Token, shutdown.Cancel).WaitAsync(TimeSpan.FromSeconds(2)));

        Assert.Same(injected, failure.InnerException);
        Assert.True(shutdown.IsCancellationRequested);
    }

    [Fact]
    public async Task UnexpectedNormalWorkerExit_IsFatalWhileSiblingIsStillRunning()
    {
        var sibling = new TaskCompletionSource(
            TaskCreationOptions.RunContinuationsAsynchronously);
        using var shutdown = new CancellationTokenSource();

        var failure = await Assert.ThrowsAsync<InvalidOperationException>(() =>
            BrokerRuntime.AwaitWorkersAsync(
                Task.CompletedTask, sibling.Task,
                shutdown.Token, shutdown.Cancel).WaitAsync(TimeSpan.FromSeconds(2)));

        Assert.Contains("pipe server stopped unexpectedly", failure.Message,
            StringComparison.Ordinal);
        Assert.True(shutdown.IsCancellationRequested);
    }

    [Fact]
    public async Task ShutdownQuarantineDrainsCancelledRequestsBeforeFinalLockWithoutReopeningEpoch()
    {
        using var controller = new BrokerOperationController();
        var requestToken = controller.CurrentToken;
        var releaseRequest = new TaskCompletionSource(
            TaskCreationOptions.RunContinuationsAsynchronously);
        var requestDrained = new TaskCompletionSource(
            TaskCreationOptions.RunContinuationsAsynchronously);
        var request = Task.Run(async () =>
        {
            await releaseRequest.Task;
            Assert.True(requestToken.IsCancellationRequested);
            requestDrained.TrySetResult();
        });

        await BrokerRuntime.QuarantineDrainAndFinalLockAsync(
            controller.BeginSafetyLock,
            () => releaseRequest.TrySetResult(),
            async () => await request,
            () =>
            {
                Assert.True(requestDrained.Task.IsCompletedSuccessfully);
                Assert.True(controller.CurrentToken.IsCancellationRequested);
                controller.BeginSafetyLock();
                controller.EndSafetyLock(verifiedClosed: true);
                Assert.True(controller.CurrentToken.IsCancellationRequested);
                return Task.CompletedTask;
            });

        Assert.True(controller.IsSafetyLockActive);
        Assert.True(controller.CurrentToken.IsCancellationRequested);
    }

    [Fact]
    public async Task ShutdownStillRunsFinalVerifiedLockWhenWorkerCancellationSourceAlreadyDisposed()
    {
        var disposedWorkerStop = new CancellationTokenSource();
        disposedWorkerStop.Dispose();
        var finalLockRan = false;

        await BrokerRuntime.QuarantineDrainAndFinalLockAsync(
            () => { },
            () => BrokerRuntime.CancelWithoutThrow(disposedWorkerStop),
            () => Task.CompletedTask,
            () =>
            {
                finalLockRan = true;
                return Task.CompletedTask;
            });

        Assert.True(finalLockRan);
    }

    [Fact]
    public async Task ShutdownLockRetriesUntilAVerifiedCloseInsteadOfLettingTheProcessExit()
    {
        var attempts = 0;
        var heartbeats = 0;
        var log = new List<string>();

        await BrokerRuntime.RetryUntilVerifiedAsync(
            "test shutdown",
            () => ++attempts == 1
                ? Task.FromException(new IOException("injected first lock failure"))
                : Task.CompletedTask,
            TimeSpan.Zero,
            CancellationToken.None,
            log.Add,
            () => heartbeats++);

        Assert.Equal(2, attempts);
        Assert.Equal(1, heartbeats);
        Assert.Single(log);
        Assert.Contains("test shutdown safety lock failed", log[0], StringComparison.Ordinal);
    }
}
