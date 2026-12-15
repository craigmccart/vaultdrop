using VaultDrop.Broker;
using Xunit;

namespace VaultDrop.Core.Tests.Broker;

public sealed class SystemSleepBlockerTests
{
    [Fact]
    public void PowerRequestType_MatchesTheWindowsApiValues()
    {
        // POWER_REQUEST_TYPE from minwinbase.h. SystemRequired was once
        // declared as 0 - which is DisplayRequired, unsatisfiable from a
        // session-0 service - so the first real unlock armed the wrong
        // request, Windows refused, and the broker fail-locked the vault.
        Assert.Equal(0, (int)SystemSleepBlocker.PowerRequestType.DisplayRequired);
        Assert.Equal(1, (int)SystemSleepBlocker.PowerRequestType.SystemRequired);
    }
}
