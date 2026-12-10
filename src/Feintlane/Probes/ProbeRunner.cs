namespace Feintlane.Probes;

/// <summary>
/// Runs attacks on every endpoint of the map. All start together; the engine decides how many requests are in flight,
/// and its budget how many are sent.
/// </summary>
internal sealed class ProbeRunner(IReadOnlyList<IProbe> probes)
{
    /// <summary>The findings, the most severe first.</summary>
    public async Task<IReadOnlyList<Finding>> RunAsync(ProbeContext context, CancellationToken cancellationToken)
    {
        ArgumentNullException.ThrowIfNull(context);

        var runs = context.Map.Endpoints
            .SelectMany(endpoint => probes.Select(probe => probe.ProbeAsync(context, endpoint, cancellationToken)))
            .ToList();

        var findings = await Task.WhenAll(runs).ConfigureAwait(false);
        return findings
            .OfType<Finding>()
            .OrderByDescending(finding => finding.Severity)
            .ThenBy(finding => finding.AttackId, StringComparer.Ordinal)
            .ThenBy(finding => finding.Endpoint, StringComparer.Ordinal)
            .ToList();
    }
}
