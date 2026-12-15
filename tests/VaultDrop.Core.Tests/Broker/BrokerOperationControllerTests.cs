using VaultDrop.Broker;

namespace VaultDrop.Core.Tests.Broker;

public sealed class BrokerOperationControllerTests
{
    [Fact]
    public void SafetyLock_CancelsExistingAndRejectsNewPrivilegedOperationsUntilVerified()
    {
        using var controller = new BrokerOperationController();
        var inFlight = controller.CurrentToken;

        controller.BeginSafetyLock();

        Assert.True(inFlight.IsCancellationRequested);
        Assert.True(controller.CurrentToken.IsCancellationRequested);

        controller.EndSafetyLock(verifiedClosed: true);

        Assert.False(controller.CurrentToken.IsCancellationRequested);
    }

    [Fact]
    public void OverlappingSafetyRequestsRemainQuarantinedUntilTheLastCallerFinishes()
    {
        using var controller = new BrokerOperationController();

        controller.BeginSafetyLock();
        controller.BeginSafetyLock();

        Assert.True(controller.IsSafetyLockActive);
        controller.EndSafetyLock(verifiedClosed: true);

        Assert.True(controller.IsSafetyLockActive);
        Assert.True(controller.CurrentToken.IsCancellationRequested);

        controller.EndSafetyLock(verifiedClosed: true);

        Assert.False(controller.IsSafetyLockActive);
        Assert.False(controller.CurrentToken.IsCancellationRequested);
    }

    [Fact]
    public void LastFailedSafetyRequestKeepsQuarantineUntilALaterVerifiedClose()
    {
        using var controller = new BrokerOperationController();

        controller.BeginSafetyLock();
        controller.BeginSafetyLock();
        controller.EndSafetyLock(verifiedClosed: true);
        controller.EndSafetyLock(verifiedClosed: false);

        Assert.True(controller.IsSafetyLockActive);
        Assert.True(controller.CurrentToken.IsCancellationRequested);

        controller.VerifiedVaultClosed();

        Assert.False(controller.IsSafetyLockActive);
        Assert.False(controller.CurrentToken.IsCancellationRequested);
    }
}
