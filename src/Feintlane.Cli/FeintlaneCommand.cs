using System.CommandLine;
using System.CommandLine.Help;

namespace Feintlane.Cli;

/// <summary>The <c>feintlane</c> command, with help and the version from the parser.</summary>
internal static class FeintlaneCommand
{
    public static Task<int> RunAsync(string[] args, TextWriter output, TextWriter error, CancellationToken cancellationToken)
    {
        ArgumentNullException.ThrowIfNull(args);
        ArgumentNullException.ThrowIfNull(output);
        ArgumentNullException.ThrowIfNull(error);

        // Not a RootCommand: that takes its name from the assembly, Feintlane.Cli, and people type feintlane.
        var root = new Command("feintlane", "Attacks your own HTTP API from its OpenAPI document and reports what it can prove. Use it only on systems you own or are allowed in writing to test.")
        {
            new HelpOption(),
            new VersionOption()
        };

        var parsed = root.Parse(args);
        return parsed.InvokeAsync(new InvocationConfiguration { Output = output, Error = error }, cancellationToken);
    }
}
