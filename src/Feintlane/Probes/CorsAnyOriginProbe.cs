using Feintlane.Engine;
using Feintlane.Findings;
using Feintlane.Mapping;

namespace Feintlane.Probes;

/// <summary>
/// FA801: the endpoint lets a website on any origin read its response with the visitor's cookies, because it echoes the
/// request's <c>Origin</c> and allows credentials.
/// </summary>
internal sealed class CorsAnyOriginProbe : IProbe
{
    // A name under example.com, a domain no one can register, so the origin cannot be one the API really trusts.
    private const string Origin = "https://feintlane-origin-check.example.com";

    public AttackDescriptor Attack { get; } = new(
        "FA801", ApiRisk.SecurityMisconfiguration, Severity.Medium, "Any website can read the response with the visitor's credentials (CORS).");

    public async Task<ProbeOutcome> ProbeAsync(ProbeContext context, ApiEndpoint endpoint, CancellationToken cancellationToken)
    {
        var sample = SampleRequestBuilder.For(endpoint);
        var request = sample with { Headers = [.. sample.Headers, new("Origin", Origin)] };

        var exchange = await context.SendAsync(request, Identity.Anonymous, cancellationToken).ConfigureAwait(false);
        if (exchange.Outcome != ExchangeOutcome.Completed)
            return ProbeOutcome.None;

        var allowedOrigin = exchange.Header("Access-Control-Allow-Origin");
        var credentials = exchange.Header("Access-Control-Allow-Credentials");
        return string.Equals(allowedOrigin, Origin, StringComparison.OrdinalIgnoreCase)
            && string.Equals(credentials?.Trim(), "true", StringComparison.OrdinalIgnoreCase)
            ? ProbeOutcome.Found(context.Report(Attack, endpoint, exchange, Identity.Anonymous,
                $"A request from the origin {Origin}, which the API cannot know, got Access-Control-Allow-Origin: {allowedOrigin} and Access-Control-Allow-Credentials: true."))
            : ProbeOutcome.None;
    }
}
