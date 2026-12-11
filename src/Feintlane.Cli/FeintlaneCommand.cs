using System.CommandLine;
using System.CommandLine.Help;

namespace Feintlane.Cli;

/// <summary>The <c>feintlane</c> command, with help and the version from the parser.</summary>
internal static class FeintlaneCommand
{
    public static Task<int> RunAsync(string[] args, TextWriter output, TextWriter error, CancellationToken cancellationToken) =>
        RunAsync(args, output, error, FeintlaneScanner.ScanAsync, Environment.GetEnvironmentVariable, cancellationToken);

    /// <summary>Runs the command with the scanner and environment given: tests pass an in-process API and their own variables.</summary>
    internal static async Task<int> RunAsync(
        string[] args, TextWriter output, TextWriter error, ScanRunner scan, Func<string, string?> environment, CancellationToken cancellationToken)
    {
        ArgumentNullException.ThrowIfNull(args);
        ArgumentNullException.ThrowIfNull(output);
        ArgumentNullException.ThrowIfNull(error);
        ArgumentNullException.ThrowIfNull(scan);
        ArgumentNullException.ThrowIfNull(environment);

        // Not a RootCommand: that takes its name from the assembly, Feintlane.Cli, and people type feintlane.
        var root = new Command("feintlane", "Attacks your own HTTP API from its OpenAPI document and reports what it can prove. Use it only on systems you own or are allowed in writing to test.")
        {
            new HelpOption(),
            new VersionOption(),
            new ScanCommand(scan, environment).Command
        };

        var parsed = root.Parse(args);

        // A mistake on the command line exits with 2, as every other failure to scan does: 1 means findings.
        if (parsed.Errors.Count > 0 && !HelpAsked(parsed))
        {
            foreach (var message in ParseErrors.Describe(parsed, args))
                await error.WriteLineAsync(message).ConfigureAwait(false);

            await error.WriteLineAsync("Run 'feintlane scan --help' to see the options.").ConfigureAwait(false);
            return ExitCodes.Failed;
        }

        return await parsed.InvokeAsync(new InvocationConfiguration { Output = output, Error = error }, cancellationToken).ConfigureAwait(false);
    }

    private static bool HelpAsked(ParseResult parsed) => parsed.Action is HelpAction;
}
