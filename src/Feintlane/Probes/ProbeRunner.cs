using System.Collections.Concurrent;

namespace Feintlane.Probes;

/// <summary>
/// Runs attacks on every endpoint of the map. All start together; the engine decides how many requests are in flight,
/// and its budget how many are sent.
/// </summary>
internal sealed class ProbeRunner(IReadOnlyList<IProbe> probes)
{
    /// <summary>
    /// The findings, the most severe first. When <paramref name="cancellationToken"/> is cancelled, the run stops at once
    /// and returns what was proved before.
    /// </summary>
    public async Task<ProbeRun> RunAsync(ProbeContext context, CancellationToken cancellationToken)
    {
        ArgumentNullException.ThrowIfNull(context);

        var found = new ConcurrentQueue<Finding>();
        var runs = context.Map.Endpoints
            .SelectMany(endpoint => probes.Select(probe => RunAsync(probe, context, endpoint, found, cancellationToken)))
            .ToList();

        var cancelled = false;
        try
        {
            await Task.WhenAll(runs).ConfigureAwait(false);
        }
        catch (OperationCanceledException) when (cancellationToken.IsCancellationRequested)
        {
            cancelled = true;
        }

        var findings = found
            .OrderByDescending(finding => finding.Severity)
            .ThenBy(finding => finding.AttackId, StringComparer.Ordinal)
            .ThenBy(finding => finding.Endpoint, StringComparer.Ordinal)
            .ToList();
        return new ProbeRun(findings, cancelled);
    }

    private static async Task RunAsync(IProbe probe, ProbeContext context, Mapping.ApiEndpoint endpoint, ConcurrentQueue<Finding> found, CancellationToken cancellationToken)
    {
        if (await probe.ProbeAsync(context, endpoint, cancellationToken).ConfigureAwait(false) is { } finding)
            found.Enqueue(finding);
    }
}
