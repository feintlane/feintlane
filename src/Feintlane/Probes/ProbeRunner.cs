using System.Collections.Concurrent;
using Feintlane.Mapping;

namespace Feintlane.Probes;

/// <summary>
/// Runs attacks on every endpoint of the map. All start together; the engine decides how many requests are in flight,
/// and its budget how many are sent.
/// </summary>
internal sealed class ProbeRunner(IReadOnlyList<IProbe> probes)
{
    /// <summary>
    /// The findings, the most severe first, and the attacks that could not run, by attack and reason. When
    /// <paramref name="cancellationToken"/> is cancelled, the run stops at once and returns what was proved before, and no
    /// attack as untested: after a cancel, every endpoint may be.
    /// </summary>
    public async Task<ProbeRun> RunAsync(ProbeContext context, CancellationToken cancellationToken)
    {
        ArgumentNullException.ThrowIfNull(context);

        var found = new ConcurrentQueue<Finding>();
        var untested = new ConcurrentQueue<(string Attack, UntestedReason Reason, string Endpoint)>();
        var runs = context.Map.Endpoints
            .SelectMany(endpoint => probes.Select(probe => RunAsync(probe, context, endpoint, found, untested, cancellationToken)))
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
        return new ProbeRun(findings, cancelled ? [] : Untested(untested), cancelled);
    }

    private static async Task RunAsync(
        IProbe probe, ProbeContext context, ApiEndpoint endpoint, ConcurrentQueue<Finding> found,
        ConcurrentQueue<(string, UntestedReason, string)> untested, CancellationToken cancellationToken)
    {
        // Set inside this method, the tracker belongs to this attack on this endpoint alone: an async method's changes to
        // its flow do not reach its caller.
        var unanswered = context.TrackUnanswered();
        var outcome = await probe.ProbeAsync(context, endpoint, cancellationToken).ConfigureAwait(false);
        if (outcome.Finding is { } finding)
            found.Enqueue(finding);
        else if ((unanswered.Reason ?? outcome.Untested) is { } reason)
            untested.Enqueue((probe.Attack.Id, reason, endpoint.ToString()));
    }

    private static List<UntestedAttack> Untested(IEnumerable<(string Attack, UntestedReason Reason, string Endpoint)> untested) =>
        [.. untested
            .GroupBy(entry => (entry.Attack, entry.Reason))
            .Select(group => new UntestedAttack
            {
                AttackId = group.Key.Attack,
                Reason = group.Key.Reason.Code,
                Why = group.Key.Reason.Why,
                Fix = group.Key.Reason.Fix,
                Endpoints = [.. group.Select(entry => entry.Endpoint).Order(StringComparer.Ordinal)]
            })
            .OrderBy(attack => attack.AttackId, StringComparer.Ordinal)
            .ThenBy(attack => attack.Reason, StringComparer.Ordinal)];
}
