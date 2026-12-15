using VaultDrop.Core.Broker;

namespace VaultDrop.Core.Tests.Broker;

public sealed class ChallengeStoreTests
{
    [Fact]
    public void ChallengeFromCancelledSafetyEpochCannotBeConsumed()
    {
        var store = new ChallengeStore();
        using var epoch = new CancellationTokenSource();
        var challenge = store.Issue(BrokerOperation.UnlockVault, epoch.Token);

        epoch.Cancel();

        var failure = Assert.Throws<BrokerSecurityException>(() =>
            store.Consume(challenge.Id, BrokerOperation.UnlockVault));
        Assert.Equal(BrokerErrorCodes.InvalidChallenge, failure.Code);
    }

    private sealed class ManualTimeProvider(DateTimeOffset now) : TimeProvider
    {
        public DateTimeOffset Now { get; set; } = now;
        public override DateTimeOffset GetUtcNow() => Now;
    }

    [Fact]
    public void Challenge_IsSingleUse_AndBoundToItsOperation()
    {
        var clock = new ManualTimeProvider(new DateTimeOffset(2026, 8, 30, 10, 0, 0, TimeSpan.Zero));
        var store = new ChallengeStore(clock, TimeSpan.FromSeconds(60));
        var challenge = store.Issue(BrokerOperation.UnlockVault);

        var payload = store.Consume(challenge.Id, BrokerOperation.UnlockVault);

        Assert.Equal(Convert.FromBase64String(challenge.PayloadBase64), payload);
        Assert.Contains("VaultDrop", System.Text.Encoding.UTF8.GetString(payload));
        var replay = Assert.Throws<BrokerSecurityException>(
            () => store.Consume(challenge.Id, BrokerOperation.UnlockVault));
        Assert.Equal(BrokerErrorCodes.InvalidChallenge, replay.Code);
    }

    [Fact]
    public void WrongOperation_BurnsTheChallenge()
    {
        var store = new ChallengeStore();
        var challenge = store.Issue(BrokerOperation.UnlockVault);

        var wrongUse = Assert.Throws<BrokerSecurityException>(
            () => store.Consume(challenge.Id, BrokerOperation.CreateVault));

        Assert.Equal(BrokerErrorCodes.InvalidChallenge, wrongUse.Code);
        Assert.Throws<BrokerSecurityException>(
            () => store.Consume(challenge.Id, BrokerOperation.UnlockVault));
    }

    [Fact]
    public void ExpiredChallenge_IsRejectedAndRemoved()
    {
        var clock = new ManualTimeProvider(new DateTimeOffset(2026, 8, 30, 10, 0, 0, TimeSpan.Zero));
        var store = new ChallengeStore(clock, TimeSpan.FromSeconds(30));
        var challenge = store.Issue(BrokerOperation.UnlockVault);
        clock.Now = clock.Now.AddSeconds(31);

        var expired = Assert.Throws<BrokerSecurityException>(
            () => store.Consume(challenge.Id, BrokerOperation.UnlockVault));

        Assert.Equal(BrokerErrorCodes.ExpiredChallenge, expired.Code);
        Assert.Throws<BrokerSecurityException>(
            () => store.Consume(challenge.Id, BrokerOperation.UnlockVault));
    }
}
