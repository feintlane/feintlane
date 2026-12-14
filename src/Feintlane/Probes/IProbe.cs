using Feintlane.Findings;
using Feintlane.Mapping;

namespace Feintlane.Probes;

/// <summary>
/// One attack. It runs on one endpoint at a time and reports at most one finding there, only when a deterministic check
/// proved the hole, or says why it could not run there. A new attack is a new probe, never a branch in an existing one.
/// </summary>
internal interface IProbe
{
    AttackDescriptor Attack { get; }

    /// <summary>
    /// Attacks <paramref name="endpoint"/>: the finding it proved, why it could not run when the user can change that, or
    /// <see cref="ProbeOutcome.None"/>. A request that went unanswered needs no reason of its own: the runner notes it.
    /// </summary>
    Task<ProbeOutcome> ProbeAsync(ProbeContext context, ApiEndpoint endpoint, CancellationToken cancellationToken);
}
