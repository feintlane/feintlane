using System.Xml.Linq;

namespace Feintlane.Tests;

/// <summary>Finds the repository's own files from the test's output folder, so tests can check them.</summary>
internal static class RepositoryFiles
{
    public static string Root { get; } = FindRoot();

    public static string Path(params string[] parts) => System.IO.Path.Combine([Root, .. parts]);

    public static string Version() =>
        XDocument.Load(Path("Directory.Build.props")).Descendants("Version").Single().Value;

    private static string FindRoot()
    {
        var directory = new DirectoryInfo(AppContext.BaseDirectory);
        while (directory is not null && !File.Exists(System.IO.Path.Combine(directory.FullName, "Feintlane.slnx")))
            directory = directory.Parent;

        return directory?.FullName ?? throw new InvalidOperationException("Feintlane.slnx was not found above the test output folder.");
    }
}
