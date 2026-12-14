using Feintlane.Engine;
using Feintlane.Findings;
using Feintlane.Mapping;

namespace Feintlane.Probes;

/// <summary>
/// FA802: the response does not tell browsers to keep to its content type (<c>X-Content-Type-Options: nosniff</c>), so
/// a browser may run it as a script or a page. Reads the sample answer; sends nothing of its own.
/// </summary>
internal sealed class MissingSecurityHeadersProbe : IProbe
{
    // Named in the evidence when they are missing too; only nosniff decides, as it is right for every API response.
    private static readonly string[] Recommended = ["Content-Security-Policy", "Cache-Control"];

    public AttackDescriptor Attack { get; } = new(
        "FA802", ApiRisk.SecurityMisconfiguration, Severity.Low, "The response lacks security headers.");

    public async Task<ProbeOutcome> ProbeAsync(ProbeContext context, ApiEndpoint endpoint, CancellationToken cancellationToken)
    {
        var caller = context.Caller(endpoint);
        var exchange = await context.BaselineAsync(endpoint, caller, cancellationToken).ConfigureAwait(false);
        if (exchange.Outcome != ExchangeOutcome.Completed
            || string.Equals(exchange.Header("X-Content-Type-Options")?.Trim(), "nosniff", StringComparison.OrdinalIgnoreCase))
        {
            return ProbeOutcome.None;
        }

        var missing = Recommended.Where(name => exchange.Header(name) is null).Prepend("X-Content-Type-Options: nosniff");
        return ProbeOutcome.Found(context.Report(Attack, endpoint, exchange, caller,
            $"The response ({exchange.StatusText()}) lacks {string.Join(", ", missing)}."));
    }
}
