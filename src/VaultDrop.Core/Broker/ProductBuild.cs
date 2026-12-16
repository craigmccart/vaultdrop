using System.Reflection;
using VaultDrop.Core.Engine;

namespace VaultDrop.Core.Broker;

public static class ProductBuild
{
    public static readonly Version Number = Version.Parse(typeof(ProductBuild).Assembly
        .GetCustomAttribute<AssemblyFileVersionAttribute>()!.Version);
    public static readonly string Label = typeof(ProductBuild).Assembly
        .GetCustomAttribute<AssemblyInformationalVersionAttribute>()!.InformationalVersion;
    public static string ProtocolIdentity => $"VaultDrop/1/{Number}";
    public static bool Matches(string? identity) => identity == ProtocolIdentity;
}

internal sealed record InstalledBuild(Version Number, string BrokerHash, string DesktopHash, string SetupHash)
{
    internal void CheckUpgrade(InstalledBuild next)
    {
        if (next.Number < Number)
            throw new InvalidOperationException("This PC has used a newer VaultDrop. Use that installer or a later release.");
        if (next.Number == Number && this != next)
            throw new InvalidOperationException("This build number has different files. Use the original installer.");
    }

    internal static void RequireSafeMaintenance(BrokerSettings settings, VaultState state, bool uninstall)
    {
        if (settings.Version != 1 || settings.Provisioning || settings.PendingReenrolSecretBase64 != null
            || settings.PendingReenrolHelloPublicKeyBase64 != null || settings.PendingReenrolRecoveryDeliveryId != null)
            throw new InvalidOperationException("Finish setup or recovery before changing VaultDrop.");
        if (uninstall && (settings.PendingRecoveryBase64 != null || settings.PendingRecoveryDeliveryId != null))
            throw new InvalidOperationException("Save and confirm your recovery key before removing VaultDrop.");
        if (state != VaultState.Locked && !(state == VaultState.NoVault && settings.WrappedSecretBase64 == null))
            throw new InvalidOperationException("Connect the vault, lock it and exit VaultDrop before continuing.");
    }
}
