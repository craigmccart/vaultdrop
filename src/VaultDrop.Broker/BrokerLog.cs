namespace VaultDrop.Broker;

internal static class BrokerLog
{
    private static readonly object Gate = new();

    public static void Write(string message)
    {
        try
        {
            lock (Gate)
            {
                Directory.CreateDirectory(BrokerPaths.DataDirectory);
                File.AppendAllText(BrokerPaths.LogPath,
                    $"[{DateTimeOffset.Now:yyyy-MM-dd HH:mm:ss zzz}] {message}{Environment.NewLine}");
            }
        }
        catch { /* logging must never weaken the broker's fail-closed behaviour */ }
    }
}
