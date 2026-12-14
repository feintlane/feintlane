using System.Text;
using Feintlane.Engine;
using Feintlane.Findings;
using Feintlane.Mapping;

namespace Feintlane.Probes;

/// <summary>
/// FA804: the path answers <c>TRACE</c> by echoing the request, headers included, so a script that can send one reads
/// headers it is never meant to see. Runs once per path, on its first endpoint, and reports a <c>TRACE</c> endpoint.
/// </summary>
internal sealed class TraceEchoProbe : IProbe
{
    public const string CanaryHeader = "X-Feintlane-Trace";

    public AttackDescriptor Attack { get; } = new(
        "FA804", ApiRisk.SecurityMisconfiguration, Severity.Low, "TRACE echoes the request back (cross-site tracing).");

    public async Task<ProbeOutcome> ProbeAsync(ProbeContext context, ApiEndpoint endpoint, CancellationToken cancellationToken)
    {
        if (!ReferenceEquals(context.Map.Endpoints.First(other => other.Path == endpoint.Path), endpoint))
            return ProbeOutcome.None;

        // A value no server sends on its own: finding it in the answer proves the answer echoes the request.
        var canary = Guid.NewGuid().ToString("N");
        var sample = SampleRequestBuilder.For(endpoint);
        var request = new ApiRequest("TRACE", sample.PathAndQuery, [new(CanaryHeader, canary)], Body: null, MediaType: null);

        var exchange = await context.SendAsync(request, Identity.Anonymous, cancellationToken).ConfigureAwait(false);
        if (!exchange.Succeeded() || !Encoding.UTF8.GetString(exchange.ResponseBody.Span).Contains(canary, StringComparison.Ordinal))
            return ProbeOutcome.None;

        return ProbeOutcome.Found(context.Report(Attack, endpoint with { Method = "TRACE" }, exchange, Identity.Anonymous,
            $"A TRACE request with the header {CanaryHeader}: {canary} got {exchange.StatusText()}, and the response repeats the header."));
    }
}
