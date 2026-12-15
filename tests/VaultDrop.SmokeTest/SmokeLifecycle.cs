internal static class SmokeLifecycle
{
    public static async Task RequireAllRemovedAsync(
        IEnumerable<string> paths,
        Func<string, Task<bool>> remove,
        Action<string, bool> report)
    {
        var remaining = new List<string>();
        foreach (var path in paths)
        {
            var removed = await remove(path);
            report(path, removed);
            if (!removed) remaining.Add(path);
        }

        if (remaining.Count != 0)
            throw new InvalidOperationException(
                $"{remaining.Count} orphaned test vault(s) could not be removed: " +
                string.Join(", ", remaining.Select(Path.GetFileName)));
    }

    public static async Task<bool> RunAsync(
        Func<Task> body,
        Func<Task> cleanup,
        Action<Exception> reportFailure)
    {
        var succeeded = true;
        try
        {
            await body();
        }
        catch (Exception ex)
        {
            succeeded = false;
            reportFailure(ex);
        }
        finally
        {
            try
            {
                await cleanup();
            }
            catch (Exception ex)
            {
                succeeded = false;
                reportFailure(ex);
            }
        }

        return succeeded;
    }
}
