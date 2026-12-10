using Feintlane.Engine;
using Feintlane.Mapping;
using Feintlane.Probes;
using Feintlane.Tests.Samples;
using Microsoft.Extensions.Logging.Abstractions;

namespace Feintlane.Tests.Probes;

/// <summary>Runs attacks against the sample API in this process, as a scan would.</summary>
internal static class SampleApiScan
{
    public static async Task<(IReadOnlyList<Finding> Findings, int RequestsSent)> RunAsync(
        VulnApiHost api, IReadOnlyList<IProbe> probes, IReadOnlyList<Identity> identities, int requestBudget = HttpEngineOptions.DefaultRequestBudget)
    {
        using var http = new HttpMessageInvoker(api.CreateHandler());
        var result = await new ApiDocumentLoader(http).LoadAsync("http://localhost/openapi/v1.json", CancellationToken.None);
        Assert.True(result.Succeeded, string.Join(Environment.NewLine, result.Errors));

        using var engine = new ScanHttpEngine(
            ScanTarget.Create("http://localhost", ownershipConfirmed: false),
            result.Map.BasePath,
            new HttpEngineOptions { RequestBudget = requestBudget },
            api.CreateHandler(),
            TimeProvider.System,
            NullLogger.Instance);

        var context = new ProbeContext(result.Map, identities, engine, TimeProvider.System);
        var findings = await new ProbeRunner(probes).RunAsync(context, CancellationToken.None);
        return (findings, engine.RequestsSent);
    }

    /// <summary>A valid token as the default identity and an expired one as <c>expired</c>.</summary>
    public static IReadOnlyList<Identity> Identities(VulnApiHost api) =>
        IdentityParser.Parse($"Bearer {api.Token("alice", TimeSpan.FromHours(1))}", [$"expired=Bearer {api.Token("alice", TimeSpan.FromHours(-1))}"]);
}
