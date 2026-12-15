using System.Text.RegularExpressions;

internal sealed record SmokeRunOptions(string WorkDirectory)
{
    private static readonly Regex SafeDirectoryName = new(
        @"^VaultDropTest-\d{8}-\d{9}-[A-F0-9]{8,64}$",
        RegexOptions.CultureInvariant | RegexOptions.IgnoreCase);

    public static SmokeRunOptions Parse(string[] args)
    {
        if (args.Length != 2
            || !string.Equals(args[0], "--work-dir", StringComparison.OrdinalIgnoreCase)
            || string.IsNullOrWhiteSpace(args[1]))
            throw new ArgumentException(
                "Usage: VaultDrop.SmokeTest --work-dir <absolute VaultDropTest run directory>.");

        if (!Path.IsPathFullyQualified(args[1]))
            throw new ArgumentException("The smoke work directory must be an absolute path.");

        var fullPath = Path.GetFullPath(args[1]).TrimEnd(
            Path.DirectorySeparatorChar, Path.AltDirectorySeparatorChar);
        var root = Path.GetPathRoot(fullPath)?.TrimEnd(
            Path.DirectorySeparatorChar, Path.AltDirectorySeparatorChar);
        var parent = Directory.GetParent(fullPath)?.FullName.TrimEnd(
            Path.DirectorySeparatorChar, Path.AltDirectorySeparatorChar);
        var directoryName = Path.GetFileName(fullPath);
        if (string.IsNullOrWhiteSpace(root)
            || string.IsNullOrWhiteSpace(parent)
            || string.Equals(fullPath, root, StringComparison.OrdinalIgnoreCase)
            || string.Equals(parent, root, StringComparison.OrdinalIgnoreCase)
            || !SafeDirectoryName.IsMatch(directoryName))
            throw new ArgumentException(
                "The smoke work directory must use the run-specific VaultDropTest name.");

        return new SmokeRunOptions(fullPath);
    }

    public IReadOnlyList<string> DiscoverPriorRunDirectories()
    {
        var workRoot = Directory.GetParent(WorkDirectory)?.FullName
            ?? throw new InvalidOperationException("The smoke work root is unavailable.");
        var volumeRoot = Path.GetPathRoot(workRoot)?.TrimEnd(
            Path.DirectorySeparatorChar, Path.AltDirectorySeparatorChar);
        if (string.Equals(
                workRoot.TrimEnd(Path.DirectorySeparatorChar, Path.AltDirectorySeparatorChar),
                volumeRoot,
                StringComparison.OrdinalIgnoreCase))
            throw new InvalidOperationException("Refusing to sweep a volume root.");

        var discovered = new List<string>();
        foreach (var path in Directory.EnumerateDirectories(
                     workRoot, "VaultDropTest-*", SearchOption.TopDirectoryOnly))
        {
            var info = new DirectoryInfo(path);
            try
            {
                if ((info.Attributes & FileAttributes.ReparsePoint) != 0
                    || !SafeDirectoryName.IsMatch(info.Name)
                    || string.Equals(info.FullName, WorkDirectory,
                        StringComparison.OrdinalIgnoreCase))
                    continue;
            }
            catch (FileNotFoundException)
            {
                continue;
            }
            catch (DirectoryNotFoundException)
            {
                continue;
            }

            discovered.Add(info.FullName);
        }

        discovered.Sort(StringComparer.OrdinalIgnoreCase);
        return discovered;
    }
}
