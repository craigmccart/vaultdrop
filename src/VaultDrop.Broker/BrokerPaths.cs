namespace VaultDrop.Broker;

internal static class BrokerPaths
{
    public const string TpmKeyName = "VaultDrop.BitLockerWrapping.v1";

    public static string DataDirectory => Path.Combine(
        Environment.GetFolderPath(Environment.SpecialFolder.CommonApplicationData), "VaultDrop");
    public static string SettingsPath => Path.Combine(DataDirectory, "broker.json");
    public static string LogPath => Path.Combine(DataDirectory, "broker.log");
}
