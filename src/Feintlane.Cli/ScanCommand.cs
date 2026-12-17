using System.CommandLine;
using System.Globalization;
using System.Text;
using Feintlane.Reports;

namespace Feintlane.Cli;

/// <summary><c>feintlane scan</c>: scans an API and writes its report to the console, and to files when asked.</summary>
internal sealed class ScanCommand
{
    /// <summary>Read when <c>--auth</c> is left out, so the credential stays out of the shell history and the process list.</summary>
    public const string AuthVariable = "FEINTLANE_AUTH";

    private readonly Option<string> spec = new("--spec")
    {
        HelpName = "path-or-url",
        Description = "The API's OpenAPI document in JSON: a file path, or the URL the API serves it at.",
        Required = true
    };

    private readonly Option<string> target = new("--target")
    {
        HelpName = "url",
        Description = "The API's base URL, such as http://localhost:5080. Every request goes there and nowhere else.",
        Required = true
    };

    private readonly Option<string?> auth = new("--auth")
    {
        HelpName = "credential",
        Description = $"The credential of the identity 'default': 'Bearer <token>', 'Basic <credentials>', 'header:<Name>=<value>', 'query:<name>=<value>' or 'cookie:<name>=<value>'. Read from {AuthVariable} when left out. Without it, Feintlane scans as anonymous only."
    };

    private readonly Option<string[]> identity = new("--identity")
    {
        HelpName = "name[=credential]",
        Description = "Another identity; repeat for more. The name alone, such as bob, reads the credential from FEINTLANE_BOB. Give an expired token, such as expired=<token>, to test that expired tokens are refused.",
        AllowMultipleArgumentsPerToken = false
    };

    private readonly Option<string?> admin = new("--admin")
    {
        HelpName = "name[=credential]",
        Description = "An admin, given like --identity, to test whether the ordinary users of --auth and --identity can call the admin's endpoints: those with 'admin' in their path, and those of --admin-only."
    };

    private readonly Option<string[]> adminOnly = new("--admin-only")
    {
        HelpName = "path",
        Description = "A path only an admin may call, as the document writes it, with * for anything, such as \"/reports/*\"; repeat for more. Needed only for paths without 'admin' in them.",
        AllowMultipleArgumentsPerToken = false
    };

    private readonly Option<string[]> shared = new("--shared")
    {
        HelpName = "path",
        Description = "A path every signed-in user may read on purpose, although its list shows each user only their own objects, as the document writes it, with * for anything, such as \"/articles/*\"; repeat for more. The attack that reads another user's object (FA101) leaves it out.",
        AllowMultipleArgumentsPerToken = false
    };

    private readonly Option<bool> ownTarget = new("--i-own-this-target")
    {
        Description = "Confirms you own the target or are allowed in writing to test it. Needed when it is not this machine or a private network."
    };

    private readonly Option<SafetyMode> mode = new("--mode")
    {
        Description = "safe sends only methods that change nothing. full also sends POST, PUT, PATCH and DELETE: use it only on a copy you can throw away.",
        HelpName = "safe|full",
        DefaultValueFactory = _ => SafetyMode.Safe
    };

    private readonly Option<int> budget = new("--budget")
    {
        HelpName = "requests",
        Description = "The most requests the scan sends. Raise it for a large API, lower it for a fragile one.",
        DefaultValueFactory = _ => ScanOptions.DefaultRequestBudget
    };

    private readonly Option<int> concurrency = new("--concurrency")
    {
        HelpName = "requests",
        Description = "The most requests in flight at once. Lower it for an API that limits connections.",
        DefaultValueFactory = _ => ScanOptions.DefaultMaxConcurrency
    };

    private readonly Option<int> timeout = new("--timeout")
    {
        HelpName = "seconds",
        Description = "Seconds one request may take. Raise it for a slow API.",
        DefaultValueFactory = _ => (int)ScanOptions.DefaultRequestTimeout.TotalSeconds
    };

    private readonly Option<FailThreshold> failOn = new("--fail-on")
    {
        Description = "The least severe finding that makes the command exit with 1; never keeps it at 0.",
        HelpName = "info|low|medium|high|critical|never",
        DefaultValueFactory = _ => FailThreshold.Low
    };

    private readonly Option<FileInfo?> json = new("--json")
    {
        Description = "Also write the full report as JSON to this file.",
        HelpName = "file"
    };

    private readonly Option<FileInfo?> sarif = new("--sarif")
    {
        Description = "Also write the report as SARIF 2.1.0 to this file, for GitHub code scanning.",
        HelpName = "file"
    };

    private readonly ScanRunner scan;
    private readonly Func<string, string?> environment;

    public ScanCommand(ScanRunner scan, Func<string, string?> environment)
    {
        this.scan = scan;
        this.environment = environment;

        Command = new Command("scan", "Attacks the API and reports every hole it can prove, each with a curl command that shows it again.")
        {
            spec, target, auth, identity, admin, adminOnly, shared, ownTarget, mode, budget, concurrency, timeout, failOn, json, sarif
        };
        Command.SetAction(RunAsync);
    }

    public Command Command { get; }

    private async Task<int> RunAsync(ParseResult parsed, CancellationToken cancellationToken)
    {
        var output = parsed.InvocationConfiguration.Output;
        var error = parsed.InvocationConfiguration.Error;
        var jsonFile = parsed.GetValue(json);
        var sarifFile = parsed.GetValue(sarif);

        if (jsonFile is not null && sarifFile is not null && string.Equals(jsonFile.FullName, sarifFile.FullName, StringComparison.OrdinalIgnoreCase))
        {
            await error.WriteLineAsync(CliErrorCatalog.ReportPathsClash(jsonFile.ToString()).ToString()).ConfigureAwait(false);
            return ExitCodes.Failed;
        }

        ScanResult result;
        var exitCode = ExitCodes.Clean;
        try
        {
            result = await scan(Options(parsed), cancellationToken).ConfigureAwait(false);
        }
        catch (FeintlaneException exception)
        {
            await error.WriteLineAsync(exception.Error.ToString()).ConfigureAwait(false);
            return ExitCodes.Failed;
        }
        catch (ScanCanceledException cancelled)
        {
            // Cancelled is not failed: what was proved before is still worth a report.
            result = cancelled.PartialResult;
            exitCode = ExitCodes.Cancelled;
        }

        var text = await RenderAsync(new TextReportWriter(), result).ConfigureAwait(false);
        await (result.Succeeded ? output : error).WriteAsync(text).ConfigureAwait(false);

        // Sequential: each report goes to its own file, and a failure names the one that failed.
        foreach (var (option, file, writer) in new (string, FileInfo?, IReportWriter)[] { ("--json", jsonFile, new JsonReportWriter()), ("--sarif", sarifFile, new SarifReportWriter()) })
        {
            if (file is not null && await WriteAsync(option, file, writer, result).ConfigureAwait(false) is { } failure)
            {
                await error.WriteLineAsync(failure.ToString()).ConfigureAwait(false);
                return ExitCodes.Failed;
            }
        }

        if (exitCode == ExitCodes.Cancelled)
            return exitCode;

        if (!result.Succeeded)
            return ExitCodes.Failed;

        var threshold = parsed.GetValue(failOn);
        return threshold != FailThreshold.Never && result.Findings.Any(finding => (int)finding.Severity >= (int)Severity(threshold))
            ? ExitCodes.Findings
            : ExitCodes.Clean;
    }

    private ScanOptions Options(ParseResult parsed) => new()
    {
        Document = parsed.GetValue(spec)!,
        Target = parsed.GetValue(target)!,
        TargetOwnershipConfirmed = parsed.GetValue(ownTarget),
        Auth = parsed.GetValue(auth) ?? NonEmpty(environment(AuthVariable)),
        Identities = [.. (parsed.GetValue(identity) ?? []).Select((given, index) =>
            WithCredential(given, string.Create(CultureInfo.InvariantCulture, $"Identity {index + 1} (--identity)")))],
        Admin = parsed.GetValue(admin) is { } given ? WithCredential(given, "The admin (--admin)") : null,
        AdminOnly = parsed.GetValue(adminOnly) ?? [],
        Shared = parsed.GetValue(shared) ?? [],
        Mode = parsed.GetValue(mode),
        RequestBudget = parsed.GetValue(budget),
        MaxConcurrency = parsed.GetValue(concurrency),
        RequestTimeout = TimeSpan.FromSeconds(parsed.GetValue(timeout))
    };

    /// <summary>
    /// <paramref name="given"/> as <c>name=credential</c>: as typed, or, when it is a name alone, with the credential from the
    /// variable the proofs of that identity read.
    /// </summary>
    private string WithCredential(string given, string label)
    {
        if (given.Contains('=', StringComparison.Ordinal))
            return given;

        // What was typed may be a credential whose name was forgotten: the error gives its place, never its text.
        return NonEmpty(environment(ProofVariable.NameFor(given))) is { } credential
            ? $"{given}={credential}"
            : throw new FeintlaneException(CliErrorCatalog.CredentialVariableMissing(label));
    }

    private static async Task<FeintlaneError?> WriteAsync(string option, FileInfo file, IReportWriter writer, ScanResult result)
    {
        try
        {
            // Not cancellable: a report of a cancelled scan is written after the cancellation.
            await using var stream = new FileStream(file.FullName, FileMode.Create, FileAccess.Write, FileShare.None);
            await writer.WriteAsync(result, stream, CancellationToken.None).ConfigureAwait(false);
            return null;
        }
        catch (Exception exception) when (exception is IOException or UnauthorizedAccessException)
        {
            return CliErrorCatalog.ReportNotWritten(option, file.ToString(), exception.GetType().Name);
        }
    }

    private static async Task<string> RenderAsync(IReportWriter writer, ScanResult result)
    {
        using var stream = new MemoryStream();
        await writer.WriteAsync(result, stream, CancellationToken.None).ConfigureAwait(false);
        return Encoding.UTF8.GetString(stream.ToArray());
    }

    private static Feintlane.Severity Severity(FailThreshold threshold) => threshold switch
    {
        FailThreshold.Info => Feintlane.Severity.Info,
        FailThreshold.Low => Feintlane.Severity.Low,
        FailThreshold.Medium => Feintlane.Severity.Medium,
        FailThreshold.High => Feintlane.Severity.High,
        _ => Feintlane.Severity.Critical
    };

    private static string? NonEmpty(string? value) => string.IsNullOrWhiteSpace(value) ? null : value;
}
