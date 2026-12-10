using System.Text.Json;
using Feintlane.Engine;
using Feintlane.Probes;
using Feintlane.Tests.Samples;

namespace Feintlane.Tests.Probes;

public sealed class SampleApiScanTests : IDisposable
{
    private readonly VulnApiHost api = new();

    public static TheoryData<string> Attacks { get; } = [.. ProbeCatalog.All.Select(probe => probe.Attack.Id)];

    [Fact]
    public async Task A_scan_of_the_sample_api_reports_every_marked_hole_and_nothing_else()
    {
        var (findings, _) = await SampleApiScan.RunAsync(api, ProbeCatalog.All, SampleApiScan.Identities(api));

        var expected = ExpectedFindings.Markers().Where(marker => marker.IsHole).Select(marker => $"{marker.Attack} {marker.Endpoint}");
        Assert.Equal(expected.Order(StringComparer.Ordinal), findings.Select(finding => $"{finding.AttackId} {finding.Endpoint}").Order(StringComparer.Ordinal));
    }

    [Fact]
    public async Task Every_finding_of_the_scan_carries_a_proof_that_runs_as_it_is()
    {
        var (findings, _) = await SampleApiScan.RunAsync(api, ProbeCatalog.All, SampleApiScan.Identities(api));

        Assert.NotEmpty(findings);
        Assert.All(findings, finding => Assert.True(finding.Proof.CurlIsComplete, $"{finding.AttackId} {finding.Endpoint}: {finding.Proof.Curl}"));
    }

    [Fact]
    public async Task No_token_of_the_scan_appears_in_its_findings()
    {
        var identities = SampleApiScan.Identities(api);

        var (findings, _) = await SampleApiScan.RunAsync(api, ProbeCatalog.All, identities);

        var written = JsonSerializer.Serialize(findings);
        foreach (var identity in identities.Where(identity => identity.Credential is not null))
        {
            var token = identity.Credential!.Value.Reveal()["Bearer ".Length..];
            foreach (var secretPart in token.Split('.').Skip(1))
                Assert.DoesNotContain(secretPart, written, StringComparison.Ordinal);
        }
    }

    [Theory]
    [MemberData(nameof(Attacks))]
    public async Task Each_attack_finds_its_holes_and_leaves_its_safe_twins_alone(string attack)
    {
        var probe = ProbeCatalog.All.Single(candidate => candidate.Attack.Id == attack);
        var markers = ExpectedFindings.Markers().Where(marker => marker.Attack == attack).ToList();

        var (findings, _) = await SampleApiScan.RunAsync(api, [probe], SampleApiScan.Identities(api));

        var found = findings.Select(finding => finding.Endpoint).Order(StringComparer.Ordinal).ToList();
        Assert.Equal(markers.Where(marker => marker.IsHole).Select(marker => marker.Endpoint).Order(StringComparer.Ordinal), found);
        Assert.All(markers.Where(marker => !marker.IsHole), twin => Assert.DoesNotContain(twin.Endpoint, found));
    }

    [Fact]
    public async Task Without_an_expired_token_the_expired_token_attack_sends_nothing()
    {
        var identities = IdentityParser.Parse($"Bearer {api.Token("alice", TimeSpan.FromHours(1))}", []);

        var (findings, sent) = await SampleApiScan.RunAsync(api, [new ExpiredTokenAcceptedProbe()], identities);

        Assert.Empty(findings);
        Assert.Equal(0, sent);
    }

    [Fact]
    public async Task Without_a_token_the_forged_token_attacks_send_nothing()
    {
        var (findings, sent) = await SampleApiScan.RunAsync(
            api, [new InvalidSignatureAcceptedProbe(), new UnsignedTokenAcceptedProbe()], IdentityParser.Parse(null, []));

        Assert.Empty(findings);
        Assert.Equal(0, sent);
    }

    [Fact]
    public async Task A_scan_that_runs_out_of_budget_reports_only_what_it_proved()
    {
        var expected = ExpectedFindings.Markers().Where(marker => marker.IsHole).Select(marker => $"{marker.Attack} {marker.Endpoint}").ToHashSet();

        var (findings, sent) = await SampleApiScan.RunAsync(api, ProbeCatalog.All, SampleApiScan.Identities(api), requestBudget: 5);

        Assert.True(sent <= 5, $"{sent} requests sent on a budget of 5.");
        Assert.All(findings, finding => Assert.Contains($"{finding.AttackId} {finding.Endpoint}", expected));
    }

    [Fact]
    public async Task The_sample_request_of_an_endpoint_is_sent_once_however_many_attacks_read_it()
    {
        // Only the attacks that read the baselines and send nothing of their own when there is no hole to confirm.
        IReadOnlyList<IProbe> readers = [new CredentialsNotCheckedProbe(), new MissingSecurityHeadersProbe()];
        var identities = IdentityParser.Parse(null, []);

        var (_, once) = await SampleApiScan.RunAsync(api, [readers[1]], identities);
        var (_, together) = await SampleApiScan.RunAsync(api, readers, identities);

        Assert.Equal(once, together);
    }

    public void Dispose() => api.Dispose();
}
