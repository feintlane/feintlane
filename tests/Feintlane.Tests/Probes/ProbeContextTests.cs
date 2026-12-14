using Feintlane.Engine;
using Feintlane.Mapping;
using Feintlane.Probes;
using Feintlane.Tests.Engine;
using Microsoft.Extensions.Logging.Abstractions;

namespace Feintlane.Tests.Probes;

public sealed class ProbeContextTests
{
    [Fact]
    public async Task A_read_asked_for_by_several_attacks_is_sent_once_per_identity()
    {
        await using var api = await TargetApi.StartAsync();
        using var engine = new ScanHttpEngine(
            ScanTarget.Create("http://localhost", ownershipConfirmed: false), string.Empty, new HttpEngineOptions(), api.CreateHandler(), TimeProvider.System, NullLogger.Instance);
        var identities = IdentityParser.Parse("Bearer one", ["other=Bearer two"]);
        var map = new ApiMap { Title = "Lists", SpecificationVersion = "3.1", BasePath = "", Warnings = [], Endpoints = [] };
        var context = new ProbeContext(map, identities, AdminEndpoints.Create([]), PathPatterns.Create("--shared", []), engine, TimeProvider.System);
        var list = new ApiRequest("GET", "/projects/7/issues", [], null, null);

        await Task.WhenAll(Enumerable.Range(0, 4).Select(_ => context.ReadOnceAsync(list, identities[1], CancellationToken.None)));
        await context.ReadOnceAsync(list, identities[2], CancellationToken.None);
        await context.ReadOnceAsync(list with { PathAndQuery = "/projects/8/issues" }, identities[1], CancellationToken.None);

        Assert.Equal(3, api.Requests.Count);
    }
}
