using System.Reflection;
using System.Text.RegularExpressions;
using System.Xml.Linq;

namespace Feintlane.Tests;

/// <summary>The rules of CLAUDE.md that a machine can check.</summary>
public sealed partial class ConventionTests
{
    private static IEnumerable<string> PackableProjects() =>
        Directory.GetFiles(RepositoryFiles.Path("src"), "*.csproj", SearchOption.AllDirectories)
            .Where(project => XDocument.Load(project).Descendants("IsPackable").Any(element => element.Value == "true"));

    [Fact]
    public void Every_project_under_src_is_packed_with_an_id_a_description_and_a_readme()
    {
        var projects = Directory.GetFiles(RepositoryFiles.Path("src"), "*.csproj", SearchOption.AllDirectories);
        Assert.NotEmpty(projects);

        foreach (var project in projects)
        {
            var document = XDocument.Load(project);
            string? Property(string name) => document.Descendants(name).SingleOrDefault()?.Value;

            Assert.True(Property("IsPackable") == "true", $"{project} is not packable.");
            Assert.False(string.IsNullOrWhiteSpace(Property("PackageId")), $"{project} has no PackageId.");
            Assert.False(string.IsNullOrWhiteSpace(Property("Description")), $"{project} has no Description.");
            Assert.False(string.IsNullOrWhiteSpace(Property("PackageReadmeFile")), $"{project} has no PackageReadmeFile.");
        }
    }

    [Fact]
    public void Every_library_documents_its_public_api()
    {
        foreach (var project in PackableProjects().Where(project => !XDocument.Load(project).Descendants("PackAsTool").Any()))
            Assert.True(
                XDocument.Load(project).Descendants("GenerateDocumentationFile").Any(element => element.Value == "true"),
                $"{project} does not generate its documentation file, so a public member without docs would not fail the build.");
    }

    [Fact]
    public void The_changelog_has_a_section_for_the_current_version()
    {
        var changelog = File.ReadAllText(RepositoryFiles.Path("CHANGELOG.md"));

        Assert.Contains($"## [{RepositoryFiles.Version()}]", changelog);
    }

    [Fact]
    public void No_source_file_names_a_real_host()
    {
        // No real target in code (CLAUDE.md, rule 8).
        foreach (var (file, text) in SourceFiles())
            Assert.False(RealHost().IsMatch(text), $"{file} names a real host. Use localhost or example.com.");
    }

    [Fact]
    public void No_source_file_blocks_on_a_task()
    {
        // CLAUDE.md, rule 6.
        foreach (var (file, text) in SourceFiles())
            Assert.False(BlockingWait().IsMatch(text), $"{file} blocks on a task. Await it instead.");
    }

    [Fact]
    public void No_source_file_writes_an_error_message_in_place()
    {
        // Every message comes from the package's error catalog (CLAUDE.md, rule 4).
        foreach (var (file, text) in SourceFiles())
            Assert.False(MessageInPlace().IsMatch(text), $"{file} writes an exception message in place. Add it to the error catalog.");
    }

    [Fact]
    public void Every_engine_error_code_is_unique_in_range_and_documented()
    {
        // CLAUDE.md, rule 4: a code is FL + four digits, FL1xxx for the engine, with a row in docs/errors.md.
        var codes = typeof(ErrorCodes).GetFields(BindingFlags.Public | BindingFlags.Static)
            .Select(field => (string)field.GetRawConstantValue()!)
            .ToList();
        var reference = File.ReadAllText(RepositoryFiles.Path("docs", "errors.md"));
        var documented = DocumentedEngineCode().Matches(reference).Select(match => match.Groups[1].Value).ToList();

        Assert.NotEmpty(codes);
        Assert.Equal(codes.Count, codes.Distinct().Count());
        Assert.All(codes, code => Assert.Matches("^FL1[0-9]{3}$", code));
        Assert.Equal(codes.Order(), documented.Order());
    }

    private static IEnumerable<(string File, string Text)> SourceFiles() =>
        Directory.GetFiles(RepositoryFiles.Path("src"), "*.cs", SearchOption.AllDirectories)
            .Where(file => !file.Contains($"{System.IO.Path.DirectorySeparatorChar}obj{System.IO.Path.DirectorySeparatorChar}", StringComparison.Ordinal))
            .Select(file => (file, File.ReadAllText(file)));

    [GeneratedRegex(@"https?://(?!localhost|127\.0\.0\.1|example\.(com|org)|github\.com|.*\.example\b)[a-z0-9.-]+\.[a-z]{2,}", RegexOptions.IgnoreCase)]
    private static partial Regex RealHost();

    [GeneratedRegex(@"^\| `(FL1[0-9]{3})` \|", RegexOptions.Multiline)]
    private static partial Regex DocumentedEngineCode();

    [GeneratedRegex(@"\.Result\b|\.Wait\(\)|\.GetAwaiter\(\)\.GetResult\(\)")]
    private static partial Regex BlockingWait();

    [GeneratedRegex(@"new\s+\w*Exception\(\s*\$?""")]
    private static partial Regex MessageInPlace();
}
