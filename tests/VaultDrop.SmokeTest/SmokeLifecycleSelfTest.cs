internal static class SmokeLifecycleSelfTest
{
    public static async Task<int> RunAsync()
    {
        var options = SmokeRunOptions.Parse(
            ["--work-dir", @"C:\tmp\VaultDropTest-20260830-141500000-A1B2C3D4"]);
        Require(options.WorkDirectory ==
                @"C:\tmp\VaultDropTest-20260830-141500000-A1B2C3D4",
            "the validated absolute smoke work directory must be preserved");
        RequireThrows<ArgumentException>(
            () => SmokeRunOptions.Parse(["--work-dir", @"relative\VaultDropTest-run"]),
            "a relative smoke work directory must be rejected");
        RequireThrows<ArgumentException>(
            () => SmokeRunOptions.Parse(["--work-dir", @"C:\tmp\unrelated"]),
            "a smoke work directory without the run-specific safe name must be rejected");
        RequireThrows<ArgumentException>(
            () => SmokeRunOptions.Parse(
                ["--work-dir", @"C:\VaultDropTest-20260830-141500000-A1B2C3D4"]),
            "a smoke run directory directly beneath a volume root must be rejected");

        var discoveryRoot = Path.Combine(
            Path.GetTempPath(), $"VaultDrop-sibling-self-test-{Guid.NewGuid():N}");
        var currentRun = Path.Combine(
            discoveryRoot, "VaultDropTest-20260830-141500000-A1B2C3D4");
        var priorRun = Path.Combine(
            discoveryRoot, "VaultDropTest-20260830-141400000-11223344");
        var invalidLookalike = Path.Combine(discoveryRoot, "VaultDropTest-not-a-run");
        var unrelated = Path.Combine(discoveryRoot, "unrelated");
        var nestedValidRun = Path.Combine(
            invalidLookalike, "VaultDropTest-20260830-141300000-55667788");
        try
        {
            Directory.CreateDirectory(currentRun);
            Directory.CreateDirectory(priorRun);
            Directory.CreateDirectory(nestedValidRun);
            Directory.CreateDirectory(unrelated);

            var discovered = SmokeRunOptions.Parse(["--work-dir", currentRun])
                .DiscoverPriorRunDirectories();
            Require(discovered.Count == 1
                    && string.Equals(discovered[0], priorRun,
                        StringComparison.OrdinalIgnoreCase),
                "only an immediate sibling with an exact run-specific name may be swept");
        }
        finally
        {
            if (Directory.Exists(discoveryRoot))
                Directory.Delete(discoveryRoot, recursive: true);
        }

        var orphanFailureReported = false;
        try
        {
            await SmokeLifecycle.RequireAllRemovedAsync(
                [@"C:\tmp\VaultDropTest-run\smoke-vault-old.vhdx"],
                _ => Task.FromResult(false),
                (_, removed) => orphanFailureReported = !removed);
            throw new InvalidOperationException(
                "an orphan that remains should fail the smoke lifecycle");
        }
        catch (InvalidOperationException ex) when (
            ex.Message.Contains("could not be removed", StringComparison.OrdinalIgnoreCase))
        {
            // Expected.
        }
        Require(orphanFailureReported,
            "the failed orphan cleanup must be reported before the run fails");

        var bodyFailureReported = 0;
        var cleanupAfterBodyFailureCalled = false;
        var failedBodyResult = await SmokeLifecycle.RunAsync(
            () => throw new InvalidOperationException("expected body failure"),
            () =>
            {
                cleanupAfterBodyFailureCalled = true;
                return Task.CompletedTask;
            },
            _ => bodyFailureReported++);

        Require(!failedBodyResult, "a failed smoke body must fail the run");
        Require(cleanupAfterBodyFailureCalled,
            "cleanup must run after an earlier smoke-body failure");
        Require(bodyFailureReported == 1,
            "the smoke-body failure must be reported exactly once");

        var cleanupFailureReported = 0;
        var failedCleanupResult = await SmokeLifecycle.RunAsync(
            () => Task.CompletedTask,
            () => throw new InvalidOperationException("expected cleanup failure"),
            _ => cleanupFailureReported++);

        Require(!failedCleanupResult, "a cleanup failure must fail the run");
        Require(cleanupFailureReported == 1,
            "the cleanup failure must be reported exactly once");

        var successfulResult = await SmokeLifecycle.RunAsync(
            () => Task.CompletedTask,
            () => Task.CompletedTask,
            _ => throw new InvalidOperationException("a successful run reported a failure"));

        Require(successfulResult, "a successful body and cleanup must pass the run");
        Console.WriteLine("PASS: smoke lifecycle always attempts cleanup and reports failures");
        return 0;
    }

    private static void RequireThrows<TException>(Action action, string message)
        where TException : Exception
    {
        try
        {
            action();
        }
        catch (TException)
        {
            return;
        }

        throw new InvalidOperationException(message);
    }

    private static void Require(bool condition, string message)
    {
        if (!condition) throw new InvalidOperationException(message);
    }
}
