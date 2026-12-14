using System.Text;
using System.Text.Json;
using Feintlane.Reports;
using Feintlane.Tests.Samples;
using Feintlane.Tests.Scanning;
using NJsonSchema;

namespace Feintlane.Tests.Reports;

public sealed class ReportTests : IDisposable
{
    private readonly VulnApiHost api = new();

    [Fact]
    public async Task The_sarif_report_is_valid_sarif_2_1_0()
    {
        var sarif = await WriteAsync(new SarifReportWriter(), await ScanAsync());

        var schema = await JsonSchema.FromFileAsync(RepositoryFiles.Path("tests", "Feintlane.Tests", "Reports", "sarif-schema-2.1.0.json"));
        var errors = schema.Validate(sarif);

        Assert.True(errors.Count == 0, string.Join(Environment.NewLine, errors.Select(error => $"{error.Path}: {error.Kind}")));
    }

    [Fact]
    public async Task The_sarif_report_points_each_finding_at_its_path_in_the_document_file()
    {
        var document = Path.Combine(Path.GetTempPath(), $"feintlane-{Guid.NewGuid():N}.json");
        using (var client = api.CreateClient())
            await File.WriteAllTextAsync(document, await client.GetStringAsync(SampleApiTarget.Document));

        try
        {
            var result = await SampleApiTarget.ScanAsync(api, SampleApiTarget.Options(api, document));
            using var sarif = JsonDocument.Parse(await WriteAsync(new SarifReportWriter(), result));

            var lines = await File.ReadAllLinesAsync(document);
            var run = sarif.RootElement.GetProperty("runs")[0];
            var results = run.GetProperty("results").EnumerateArray().ToList();
            Assert.Equal(result.Findings.Count, results.Count);
            foreach (var item in results)
            {
                var endpoint = item.GetProperty("locations")[0].GetProperty("logicalLocations")[0].GetProperty("fullyQualifiedName").GetString()!;
                var physical = item.GetProperty("locations")[0].GetProperty("physicalLocation");
                var line = physical.GetProperty("region").GetProperty("startLine").GetInt32();

                Assert.Equal(new Uri(document).AbsoluteUri, physical.GetProperty("artifactLocation").GetProperty("uri").GetString());
                Assert.Contains($"\"{endpoint[(endpoint.IndexOf(' ') + 1)..]}\"", lines[line - 1]);
                Assert.Equal(item.GetProperty("ruleId").GetString(), run.GetProperty("tool").GetProperty("driver").GetProperty("rules")[item.GetProperty("ruleIndex").GetInt32()].GetProperty("id").GetString());
            }
        }
        finally
        {
            File.Delete(document);
        }
    }

    [Fact]
    public async Task The_json_report_holds_every_finding_with_its_proof()
    {
        var result = await ScanAsync();

        using var json = JsonDocument.Parse(await WriteAsync(new JsonReportWriter(), result));

        var root = json.RootElement;
        Assert.Equal(JsonReportWriter.FormatVersion, root.GetProperty("formatVersion").GetInt32());
        Assert.True(root.GetProperty("succeeded").GetBoolean());
        Assert.True(root.GetProperty("complete").GetBoolean());
        Assert.Equal(result.Traffic.Sent, root.GetProperty("traffic").GetProperty("sent").GetInt32());
        var findings = root.GetProperty("findings").EnumerateArray().ToList();
        Assert.Equal(result.Findings.Select(finding => finding.AttackId), findings.Select(finding => finding.GetProperty("attackId").GetString()));
        Assert.All(findings, finding => Assert.StartsWith("curl -i ", finding.GetProperty("proof").GetProperty("curl").GetString()));
        Assert.Contains(findings, finding => finding.GetProperty("risk").GetString() == "API2:2023");
    }

    [Fact]
    public async Task The_text_report_groups_findings_by_attack_and_ends_with_a_count()
    {
        var result = await ScanAsync();

        var text = await WriteAsync(new TextReportWriter(), result);

        Assert.All(result.Findings, finding => Assert.Contains($"  {finding.Endpoint}, as {finding.Identity}", text));
        Assert.Equal(result.Findings.Select(finding => finding.AttackId).Distinct().Count(), result.Findings.Select(finding => finding.AttackId).Distinct().Count(id => text.Contains($"  {id}  ", StringComparison.Ordinal)));
        Assert.Contains($"{result.Findings.Count} findings:", text);
    }

    [Fact]
    public async Task Every_report_says_which_attacks_could_not_run_where_and_how_to_fix_it()
    {
        var result = await ScanAsync();
        Assert.NotEmpty(result.NotTested);

        using var json = JsonDocument.Parse(await WriteAsync(new JsonReportWriter(), result));
        var written = json.RootElement.GetProperty("notTested").EnumerateArray()
            .Select(entry => $"{entry.GetProperty("attackId").GetString()} {entry.GetProperty("reason").GetString()} {entry.GetProperty("fix").GetString()} "
                + string.Join(",", entry.GetProperty("endpoints").EnumerateArray().Select(endpoint => endpoint.GetString())));
        Assert.Equal(result.NotTested.Select(entry => $"{entry.AttackId} {entry.Reason} {entry.Fix} {string.Join(",", entry.Endpoints)}"), written);

        using var sarif = JsonDocument.Parse(await WriteAsync(new SarifReportWriter(), result));
        var run = sarif.RootElement.GetProperty("runs")[0];
        var notifications = run.GetProperty("invocations")[0].GetProperty("toolExecutionNotifications").EnumerateArray().ToList();
        Assert.Equal(result.NotTested.Select(entry => $"{entry.AttackId} {entry.Reason}"),
            notifications.Select(item => $"{item.GetProperty("associatedRule").GetProperty("id").GetString()} {item.GetProperty("descriptor").GetProperty("id").GetString()}"));
        Assert.All(notifications, item => Assert.Equal("warning", item.GetProperty("level").GetString()));
        Assert.True(run.GetProperty("invocations")[0].GetProperty("executionSuccessful").GetBoolean());

        var text = await WriteAsync(new TextReportWriter(), result);
        Assert.Contains("Not tested: some attacks could not run on ", text);
        Assert.All(result.NotTested, entry => Assert.Contains($"  {entry.Why} {entry.Fix}", text));
        Assert.All(result.NotTested, entry => Assert.Contains($"    {entry.AttackId} on ", text));
    }

    [Fact]
    public async Task The_text_report_shows_a_few_endpoints_of_a_long_list_and_says_how_many_more()
    {
        var result = await ScanAsync();
        var longest = result.NotTested.MaxBy(entry => entry.Endpoints.Count)!;
        Assert.True(longest.Endpoints.Count > 5);

        var text = await WriteAsync(new TextReportWriter(), result);

        Assert.Contains($"    {longest.AttackId} on {longest.Endpoints.Count} endpoints: {string.Join(", ", longest.Endpoints.Take(5))} and {longest.Endpoints.Count - 5} more\n", text.ReplaceLineEndings("\n"));
    }

    [Fact]
    public async Task No_report_holds_a_token_of_the_scan()
    {
        var options = SampleApiTarget.Options(api);
        var result = await SampleApiTarget.ScanAsync(api, options);
        var auth = options.Auth!;
        var secretParts = options.Identities.Select(identity => identity[(identity.IndexOf(' ') + 1)..]).Append(auth[(auth.IndexOf(' ') + 1)..])
            .SelectMany(token => token.Split('.').Skip(1))
            .ToList();

        foreach (IReportWriter writer in new IReportWriter[] { new TextReportWriter(), new JsonReportWriter(), new SarifReportWriter() })
        {
            var report = await WriteAsync(writer, result);
            Assert.All(secretParts, part => Assert.DoesNotContain(part, report, StringComparison.Ordinal));
        }
    }

    [Fact]
    public async Task Every_report_of_a_failed_scan_names_the_error()
    {
        var missing = Path.Combine(Path.GetTempPath(), $"feintlane-{Guid.NewGuid():N}.json");
        var result = await SampleApiTarget.ScanAsync(api, SampleApiTarget.Options(api, missing));

        foreach (IReportWriter writer in new IReportWriter[] { new TextReportWriter(), new JsonReportWriter(), new SarifReportWriter() })
            Assert.Contains(ErrorCodes.DocumentFileNotFound, await WriteAsync(writer, result));
    }

    [Fact]
    public async Task The_text_report_of_a_cancelled_scan_says_it_is_incomplete()
    {
        using var cancellation = new CancellationTokenSource();
        using var handler = new CountingHandler(api.CreateHandler(), cancelAfter: 3, cancellation);

        var cancelled = await Assert.ThrowsAsync<ScanCanceledException>(() => SampleApiTarget.ScanAsync(api, SampleApiTarget.Options(api), handler, cancellation.Token));

        Assert.Contains("The scan was cancelled", await WriteAsync(new TextReportWriter(), cancelled.PartialResult));
    }

    public void Dispose() => api.Dispose();

    private Task<ScanResult> ScanAsync() => SampleApiTarget.ScanAsync(api, SampleApiTarget.Options(api));

    private static async Task<string> WriteAsync(IReportWriter writer, ScanResult result)
    {
        using var stream = new MemoryStream();
        await writer.WriteAsync(result, stream, CancellationToken.None);
        return Encoding.UTF8.GetString(stream.ToArray());
    }
}
