using Feintlane.Engine;
using Feintlane.Mapping;
using Feintlane.Probes;
using Feintlane.Tests.Samples;

namespace Feintlane.Tests.Probes;

public sealed class AdminFunctionProbeTests : IDisposable
{
    private readonly VulnApiHost api = new();

    [Theory]
    [InlineData(true, false)]
    [InlineData(false, true)]
    [InlineData(false, false)]
    public async Task Without_both_an_admin_and_an_ordinary_user_nothing_is_sent(bool user, bool admin)
    {
        var (findings, sent) = await ScanAsync(IdentityParser.Parse(user ? api.Auth() : null, [], admin ? api.Admin() : null));

        Assert.Empty(findings);
        Assert.Equal(0, sent);
    }

    [Fact]
    public async Task An_expired_token_is_no_ordinary_user()
    {
        var expired = $"expired=Bearer {api.Token("alice", TimeSpan.FromHours(-1))}";

        var (_, sent) = await ScanAsync(IdentityParser.Parse(null, [expired], api.Admin()));

        Assert.Equal(0, sent);
    }

    [Fact]
    public async Task The_finding_proves_the_call_as_the_ordinary_user_and_says_why_it_is_an_admins()
    {
        var (findings, _) = await ScanAsync(IdentityParser.Parse(api.Auth(), [], api.Admin()));

        Assert.Equal(
            ["GET /admin/invitations/{id}", "GET /admin/users", "GET /operations/usage"],
            findings.Select(finding => finding.Endpoint).Order(StringComparer.Ordinal));
        Assert.All(findings, finding =>
        {
            Assert.Equal(ApiRisk.BrokenFunctionLevelAuthorization, finding.Risk);
            Assert.Equal("default", finding.Identity);
            Assert.True(finding.Proof.CurlIsComplete);
            Assert.Contains("answered 401", finding.Evidence, StringComparison.Ordinal);
        });
        Assert.Contains("/admin/invitations/401", findings.Single(finding => finding.Endpoint.Contains("{id}", StringComparison.Ordinal)).Proof.Curl, StringComparison.Ordinal);
        Assert.Contains("'/operations/*'", findings.Single(finding => finding.Endpoint.Contains("operations", StringComparison.Ordinal)).Evidence, StringComparison.Ordinal);
    }

    [Theory]
    [InlineData("/admin/users", true)]
    [InlineData("/v1/Admin/users", true)]
    [InlineData("/administrators", false)]
    [InlineData("/users/{admin}", false)]
    [InlineData("/reports/daily", true)]
    [InlineData("/Reports/{id}/pages", true)]
    [InlineData("/reports", false)]
    [InlineData("/users/{id}/roles", true)]
    [InlineData("/users/{id}", false)]
    public void An_endpoint_is_for_admins_when_its_path_says_admin_or_a_pattern_matches(string path, bool expected)
    {
        var endpoints = AdminEndpoints.Create(["/reports/*", "/users/{id}/roles"]);

        var reason = endpoints.Reason(new ApiEndpoint { Method = "GET", Path = path, Parameters = [], Security = [] });

        Assert.Equal(expected, reason is not null);
    }

    public void Dispose() => api.Dispose();

    private Task<(IReadOnlyList<Finding> Findings, int RequestsSent)> ScanAsync(IReadOnlyList<Identity> identities) =>
        SampleApiScan.RunAsync(api, [new AdminFunctionProbe()], identities);
}
