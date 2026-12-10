using System.Reflection;
using Feintlane.Cli;

namespace Feintlane.Tests;

public sealed class CliTests
{
    [Fact]
    public void The_tool_carries_the_version_of_the_props_file()
    {
        // --version prints the entry assembly's version. Under a test that is the test host, so the version is checked
        // where --version reads it from; CI's "The tool installs and runs" step runs the installed tool itself.
        var version = typeof(FeintlaneCommand).Assembly.GetCustomAttribute<AssemblyInformationalVersionAttribute>()?.InformationalVersion;

        Assert.Equal(RepositoryFiles.Version(), version);
    }

    [Fact]
    public async Task Help_says_to_use_it_only_on_systems_you_may_test()
    {
        var output = new StringWriter();

        var exitCode = await FeintlaneCommand.RunAsync(["--help"], output, new StringWriter(), CancellationToken.None);

        Assert.Equal(0, exitCode);
        Assert.Contains("allowed in writing to test", output.ToString());
    }
}
