using System.Text.Json;
using Feintlane.Cli;
using Feintlane.Tests.Samples;
using Feintlane.Tests.Scanning;

namespace Feintlane.Tests.Cli;

public sealed class ScanCommandTests : IDisposable
{
    private readonly VulnApiHost api = new();
    private readonly string folder = Directory.CreateTempSubdirectory("feintlane-cli-").FullName;

    [Fact]
    public async Task A_scan_that_finds_holes_prints_them_and_exits_with_1()
    {
        var run = await RunAsync(Scan(WithTokens()));

        Assert.Equal(ExitCodes.Findings, run.ExitCode);
        Assert.All(ExpectedFindings.Markers().Where(marker => marker.IsHole), hole => Assert.Contains($"  {hole.Endpoint}, as ", run.Output));
        Assert.Empty(run.Error);
    }

    [Theory]
    [InlineData("never", true, ExitCodes.Clean)]
    [InlineData("critical", true, ExitCodes.Findings)]
    [InlineData("critical", false, ExitCodes.Clean)]
    [InlineData("HIGH", false, ExitCodes.Findings)]
    public async Task The_exit_code_follows_the_least_severe_finding_that_fails(string failOn, bool tokens, int expected)
    {
        // Without tokens, the forged-token attacks (the critical ones) cannot run.
        var run = await RunAsync([.. Scan(tokens ? WithTokens() : []), "--fail-on", failOn]);

        Assert.Equal(expected, run.ExitCode);
    }

    [Fact]
    public async Task The_credential_is_read_from_the_environment_when_auth_is_left_out()
    {
        var token = api.Auth();

        var run = await RunAsync([.. Scan(), "--fail-on", "critical"], name => name == ScanCommand.AuthVariable ? token : null);

        Assert.Equal(ExitCodes.Findings, run.ExitCode);
        Assert.Contains("FA202", run.Output);
    }

    [Fact]
    public async Task The_json_and_sarif_reports_are_written_where_asked()
    {
        var json = Path.Combine(folder, "report.json");
        var sarif = Path.Combine(folder, "report.sarif");

        var run = await RunAsync([.. Scan(WithTokens()), "--json", json, "--sarif", sarif]);

        Assert.Equal(ExitCodes.Findings, run.ExitCode);
        using var report = JsonDocument.Parse(await File.ReadAllTextAsync(json));
        Assert.Equal(ExpectedFindings.Markers().Count(marker => marker.IsHole), report.RootElement.GetProperty("findings").GetArrayLength());
        using var sarifReport = JsonDocument.Parse(await File.ReadAllTextAsync(sarif));
        Assert.Equal("2.1.0", sarifReport.RootElement.GetProperty("version").GetString());
    }

    [Fact]
    public async Task A_report_in_a_folder_that_does_not_exist_fails_with_FL6001()
    {
        var run = await RunAsync([.. Scan(), "--json", Path.Combine(folder, "missing", "report.json")]);

        Assert.Equal(ExitCodes.Failed, run.ExitCode);
        Assert.Contains(CliErrorCodes.ReportNotWritten, run.Error);
    }

    [Fact]
    public async Task Two_reports_in_one_file_fail_with_FL6002_before_scanning()
    {
        var scanned = false;
        var file = Path.Combine(folder, "report");

        var run = await RunAsync([.. Scan(), "--json", file, "--sarif", file], scan: (options, cancellationToken) =>
        {
            scanned = true;
            return ScanAsync(options, cancellationToken);
        });

        Assert.Equal(ExitCodes.Failed, run.ExitCode);
        Assert.Contains(CliErrorCodes.ReportPathsClash, run.Error);
        Assert.False(scanned);
    }

    [Theory]
    [InlineData("--target", "not a url", ErrorCodes.TargetInvalid)]
    [InlineData("--spec", "missing-document.json", ErrorCodes.DocumentFileNotFound)]
    public async Task A_scan_that_cannot_run_exits_with_2_and_says_why(string option, string value, string code)
    {
        var args = Scan().ToList();
        args[args.IndexOf(option) + 1] = value;

        var run = await RunAsync([.. args]);

        Assert.Equal(ExitCodes.Failed, run.ExitCode);
        Assert.Contains(code, run.Error);
        Assert.Empty(run.Output);
    }

    [Theory]
    [InlineData("scan", "--target", "http://localhost")]
    [InlineData("scan", "--spec", "doc.json", "--target", "http://localhost", "--fail-on", "sometimes")]
    [InlineData("scan", "--spec", "doc.json", "--target", "http://localhost", "--budget", "many")]
    public async Task A_mistake_on_the_command_line_exits_with_2(params string[] args)
    {
        var run = await RunAsync(args);

        Assert.Equal(ExitCodes.Failed, run.ExitCode);
        Assert.Contains("feintlane scan --help", run.Error);
    }

    [Fact]
    public async Task A_credential_typed_without_quotes_is_not_printed()
    {
        var token = Guid.NewGuid().ToString("N");

        var run = await RunAsync([.. Scan(), "--auth", "Bearer", token]);

        Assert.Equal(ExitCodes.Failed, run.ExitCode);
        Assert.Contains($"{CliErrorCodes.ArgumentNotRecognized}: Argument 8 ", run.Error);
        Assert.DoesNotContain(token, run.Error + run.Output);
    }

    [Theory]
    [InlineData("--fail-on")]
    [InlineData("--budget")]
    [InlineData("--mode")]
    public async Task A_value_that_does_not_parse_is_not_printed(string option)
    {
        var value = Guid.NewGuid().ToString("N");

        var run = await RunAsync([.. Scan(), option, value]);

        Assert.Equal(ExitCodes.Failed, run.ExitCode);
        Assert.Contains(option, run.Error);
        Assert.DoesNotContain(value, run.Error + run.Output);
    }

    [Fact]
    public async Task A_short_value_is_hidden_without_garbling_the_message()
    {
        // "x", the document, also occurs inside the parser's word "expected".
        var run = await RunAsync(["scan", "--spec", "x", "--target", "http://localhost", "--budget", "lots"]);

        Assert.Contains("'(argument 7)' for option '--budget' as expected type", run.Error);
    }

    [Fact]
    public async Task A_cancelled_scan_exits_with_130_and_still_writes_its_report()
    {
        using var cancellation = new CancellationTokenSource();
        using var handler = new CountingHandler(api.CreateHandler(), cancelAfter: 5, cancellation);
        var json = Path.Combine(folder, "partial.json");

        var run = await RunAsync(
            [.. Scan(WithTokens()), "--json", json],
            scan: (options, cancellationToken) => FeintlaneScanner.ScanAsync(options, handler, TimeProvider.System, cancellationToken),
            cancellationToken: cancellation.Token);

        Assert.Equal(ExitCodes.Cancelled, run.ExitCode);
        Assert.Contains("The scan was cancelled", run.Output);
        using var report = JsonDocument.Parse(await File.ReadAllTextAsync(json));
        Assert.False(report.RootElement.GetProperty("complete").GetBoolean());
    }

    public void Dispose()
    {
        api.Dispose();
        Directory.Delete(folder, recursive: true);
    }

    private static string[] Scan(params string[] more) =>
        ["scan", "--spec", SampleApiTarget.Document, "--target", "http://localhost", .. more];

    private string[] WithTokens() =>
        ["--auth", api.Auth(), "--admin", api.Admin(), "--admin-only", VulnApiHost.AdminOnly, "--shared", VulnApiHost.Shared, .. api.OtherIdentities().SelectMany(identity => new[] { "--identity", identity })];

    private Task<ScanResult> ScanAsync(ScanOptions options, CancellationToken cancellationToken) =>
        FeintlaneScanner.ScanAsync(options, api.CreateHandler(), TimeProvider.System, cancellationToken);

    private async Task<(int ExitCode, string Output, string Error)> RunAsync(
        string[] args, Func<string, string?>? environment = null, ScanRunner? scan = null, CancellationToken cancellationToken = default)
    {
        var output = new StringWriter();
        var error = new StringWriter();
        var exitCode = await FeintlaneCommand.RunAsync(args, output, error, scan ?? ScanAsync, environment ?? (_ => null), cancellationToken);
        return (exitCode, output.ToString(), error.ToString());
    }
}
