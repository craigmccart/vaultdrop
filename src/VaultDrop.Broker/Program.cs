using System.ServiceProcess;

namespace VaultDrop.Broker;

internal static class Program
{
    public static async Task<int> Main(string[] args)
    {
        if (args.Contains("--console", StringComparer.OrdinalIgnoreCase))
        {
            using var cancellation = new CancellationTokenSource();
            Console.CancelKeyPress += (_, eventArgs) =>
            {
                eventArgs.Cancel = true;
                cancellation.Cancel();
            };
            var runtime = BrokerRuntime.CreateDefault();
            try
            {
                await runtime.RunAsync(cancellation.Token);
                return 0;
            }
            catch (OperationCanceledException) when (cancellation.IsCancellationRequested) { return 0; }
            finally { await runtime.DisposeAsync(); }
        }

        ServiceBase.Run(new BrokerWindowsService());
        return 0;
    }
}
