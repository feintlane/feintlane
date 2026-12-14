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
        VulnApiHost api, IReadOnlyList<IProbe> probes, IReadOnlyList<Identity> identities, int requestBudget = HttpEngineOptions.DefaultRequestBudget,
        IReadOnlyList<string>? shared = null)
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

        var context = new ProbeContext(result.Map, identities, AdminEndpoints.Create([VulnApiHost.AdminOnly]), PathPatterns.Create("--shared", shared ?? [VulnApiHost.Shared]), engine, TimeProvider.System);
        var run = await new ProbeRunner(probes).RunAsync(context, CancellationToken.None);
        return (run.Findings, engine.RequestsSent);
    }

    /// <summary>A user as the default identity, another as <c>bob</c>, an admin, and an expired token as <c>expired</c>.</summary>
    public static IReadOnlyList<Identity> Identities(VulnApiHost api) =>
        IdentityParser.Parse(api.Auth(), api.OtherIdentities(), api.Admin());
}
