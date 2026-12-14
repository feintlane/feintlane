using Feintlane.Tests.Samples;

namespace Feintlane.Tests.Scanning;

public sealed class FeintlaneScannerTests : IDisposable
{
    private readonly VulnApiHost api = new();

    [Fact]
    public async Task A_scan_of_the_sample_api_reports_its_holes_and_what_it_took()
    {
        var result = await SampleApiTarget.ScanAsync(api, SampleApiTarget.Options(api));

        Assert.True(result.Succeeded);
        Assert.True(result.Complete);
        Assert.Equal(SampleApiTarget.Document, result.Document);
        Assert.Equal("http://localhost", result.Target);
        Assert.False(string.IsNullOrWhiteSpace(result.ApiTitle));
        Assert.Equal(api.Endpoints().Count(endpoint => !endpoint.StartsWith("TRACE ", StringComparison.Ordinal) && !endpoint.Contains("openapi", StringComparison.Ordinal)), result.EndpointCount);
        Assert.InRange(result.Traffic.Sent, 1, result.Traffic.RequestBudget);
        Assert.False(result.Traffic.BudgetExhausted);

        var expected = ExpectedFindings.Markers().Where(marker => marker.IsHole).Select(marker => $"{marker.Attack} {marker.Endpoint}");
        Assert.Equal(expected.Order(StringComparer.Ordinal), result.Findings.Select(finding => $"{finding.AttackId} {finding.Endpoint}").Order(StringComparer.Ordinal));
        Assert.Equal(result.Findings.OrderByDescending(finding => finding.Severity).Select(finding => finding.Severity), result.Findings.Select(finding => finding.Severity));
    }

    [Fact]
    public async Task A_document_that_cannot_be_read_is_a_failed_result_and_nothing_is_attacked()
    {
        using var counter = new CountingHandler(api.CreateHandler());
        var missing = Path.Combine(Path.GetTempPath(), $"feintlane-{Guid.NewGuid():N}.json");

        var result = await SampleApiTarget.ScanAsync(api, SampleApiTarget.Options(api, missing), counter);

        Assert.False(result.Succeeded);
        Assert.Equal(ErrorCodes.DocumentFileNotFound, Assert.Single(result.Errors).Code);
        Assert.Empty(result.Findings);
        Assert.Equal(0, counter.Requests);
    }

    [Theory]
    [InlineData("not a url", null, ErrorCodes.TargetInvalid)]
    [InlineData("http://localhost", "alice=Bearer", ErrorCodes.IdentityMalformed)]
    public async Task A_configuration_mistake_throws_before_any_request(string target, string? identity, string code)
    {
        using var counter = new CountingHandler(api.CreateHandler());
        var options = SampleApiTarget.Options(api) with { Target = target, Identities = identity is null ? [] : [identity] };

        var error = await Assert.ThrowsAsync<FeintlaneException>(() => SampleApiTarget.ScanAsync(api, options, counter));

        Assert.Equal(code, error.Error.Code);
        Assert.Equal(0, counter.Requests);
    }

    [Theory]
    [InlineData(true, "operations/*", ErrorCodes.PathPatternInvalid)]
    [InlineData(true, "", ErrorCodes.PathPatternInvalid)]
    [InlineData(false, "/operations/*", ErrorCodes.AdminOnlyWithoutAdmin)]
    public async Task Admin_only_paths_that_cannot_be_tested_throw_before_any_request(bool admin, string pattern, string code)
    {
        using var counter = new CountingHandler(api.CreateHandler());
        var options = SampleApiTarget.Options(api) with { Admin = admin ? api.Admin() : null, AdminOnly = [pattern] };

        var error = await Assert.ThrowsAsync<FeintlaneException>(() => SampleApiTarget.ScanAsync(api, options, counter));

        Assert.Equal(code, error.Error.Code);
        Assert.Equal(0, counter.Requests);
    }

    [Fact]
    public async Task An_admin_only_path_the_document_does_not_have_fails_the_scan_before_any_attack()
    {
        using var counter = new CountingHandler(api.CreateHandler());
        var options = SampleApiTarget.Options(api) with { AdminOnly = [VulnApiHost.AdminOnly, "/operation/*"] };

        var result = await SampleApiTarget.ScanAsync(api, options, counter);

        var error = Assert.Single(result.Errors);
        Assert.Equal(ErrorCodes.PathPatternMatchesNothing, error.Code);
        Assert.Contains("--admin-only pattern '/operation/*'", error.Message, StringComparison.Ordinal);
        Assert.Equal(1, counter.Requests);
    }

    [Fact]
    public async Task A_shared_path_that_is_not_one_throws_before_any_request_and_names_its_option()
    {
        using var counter = new CountingHandler(api.CreateHandler());
        var options = SampleApiTarget.Options(api) with { Shared = [VulnApiHost.Shared, "articles"] };

        var error = await Assert.ThrowsAsync<FeintlaneException>(() => SampleApiTarget.ScanAsync(api, options, counter));

        Assert.Equal(ErrorCodes.PathPatternInvalid, error.Error.Code);
        Assert.Contains("--shared pattern 2", error.Error.Message, StringComparison.Ordinal);
        Assert.Equal(0, counter.Requests);
    }

    [Fact]
    public async Task A_shared_path_the_document_does_not_have_fails_the_scan_before_any_attack()
    {
        using var counter = new CountingHandler(api.CreateHandler());
        var options = SampleApiTarget.Options(api) with { Shared = ["/article/*"] };

        var result = await SampleApiTarget.ScanAsync(api, options, counter);

        var error = Assert.Single(result.Errors);
        Assert.Equal(ErrorCodes.PathPatternMatchesNothing, error.Code);
        Assert.Contains("--shared pattern '/article/*'", error.Message, StringComparison.Ordinal);
        Assert.Equal(1, counter.Requests);
    }

    [Fact]
    public async Task A_list_under_a_parent_is_asked_for_once_however_many_endpoints_read_from_it()
    {
        using var recorder = new RecordingHandler(api.CreateHandler());
        var alice = SampleApiTarget.Options(api).Auth;

        await SampleApiTarget.ScanAsync(api, SampleApiTarget.Options(api), recorder);

        // Once as the list under folder 11 for its file and the file's history, once as the object FA101 reads for
        // GET /folders/{folderId}/files itself: that read is an attack step of its own, never shared.
        Assert.Equal(2, recorder.Requests.Count(request => request.Path == "/folders/11/files" && request.Authorization == alice));
    }

    [Fact]
    public async Task A_budget_out_of_range_throws_before_any_request()
    {
        var options = SampleApiTarget.Options(api) with { RequestBudget = 0 };

        var error = await Assert.ThrowsAsync<FeintlaneException>(() => FeintlaneScanner.ScanAsync(options));

        Assert.Equal(ErrorCodes.RequestBudgetOutOfRange, error.Error.Code);
    }

    [Fact]
    public async Task A_cancelled_scan_stops_and_keeps_what_it_proved()
    {
        using var cancellation = new CancellationTokenSource();
        using var counter = new CountingHandler(api.CreateHandler(), cancelAfter: 12, cancellation);

        var cancelled = await Assert.ThrowsAsync<ScanCanceledException>(
            () => SampleApiTarget.ScanAsync(api, SampleApiTarget.Options(api), counter, cancellation.Token));

        var result = cancelled.PartialResult;
        var expected = ExpectedFindings.Markers().Where(marker => marker.IsHole).Select(marker => $"{marker.Attack} {marker.Endpoint}").ToHashSet();
        Assert.True(result.Succeeded);
        Assert.False(result.Complete);
        Assert.All(result.Findings, finding => Assert.Contains($"{finding.AttackId} {finding.Endpoint}", expected));
        Assert.True(counter.Requests < 30, $"{counter.Requests} requests went out after the scan was cancelled at 12.");
    }

    [Fact]
    public async Task A_small_budget_is_kept_and_reported()
    {
        var result = await SampleApiTarget.ScanAsync(api, SampleApiTarget.Options(api) with { RequestBudget = 5 });

        Assert.Equal(5, result.Traffic.Sent);
        Assert.True(result.Traffic.BudgetExhausted);
    }

    [Fact]
    public async Task A_target_that_answers_no_request_is_a_failed_scan_not_a_clean_one()
    {
        var document = Path.Combine(Path.GetTempPath(), $"feintlane-{Guid.NewGuid():N}.json");
        using (var client = api.CreateClient())
            await File.WriteAllTextAsync(document, await client.GetStringAsync(SampleApiTarget.Document));

        try
        {
            var result = await FeintlaneScanner.ScanAsync(new ScanOptions { Document = document, Target = $"http://127.0.0.1:{ClosedPort()}", RequestBudget = 8 });

            Assert.False(result.Succeeded);
            Assert.Equal(ErrorCodes.TargetUnreachable, Assert.Single(result.Errors).Code);
        }
        finally
        {
            File.Delete(document);
        }
    }

    [Fact]
    public async Task A_document_url_that_cannot_be_reached_is_a_failed_scan()
    {
        var url = $"http://127.0.0.1:{ClosedPort()}/openapi.json";

        var result = await FeintlaneScanner.ScanAsync(new ScanOptions { Document = url, Target = "http://127.0.0.1" });

        var error = Assert.Single(result.Errors);
        Assert.Equal(ErrorCodes.DocumentUnreachable, error.Code);
        Assert.Contains(url, error.Message, StringComparison.Ordinal);
    }

    public void Dispose() => api.Dispose();

    /// <summary>A port on this machine that nothing listens on: taken from the system, then let go.</summary>
    private static int ClosedPort()
    {
        var listener = new System.Net.Sockets.TcpListener(System.Net.IPAddress.Loopback, 0);
        listener.Start();
        var port = ((System.Net.IPEndPoint)listener.LocalEndpoint).Port;
        listener.Stop();
        return port;
    }
}
