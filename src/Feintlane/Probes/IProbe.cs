using Feintlane.Findings;
using Feintlane.Mapping;

namespace Feintlane.Probes;

/// <summary>
/// One attack. It runs on one endpoint at a time and reports at most one finding there, only when a deterministic check
/// proved the hole. A new attack is a new probe, never a branch in an existing one.
/// </summary>
internal interface IProbe
{
    AttackDescriptor Attack { get; }

    /// <summary>Attacks <paramref name="endpoint"/>; the finding it proved, or <see langword="null"/>.</summary>
    Task<Finding?> ProbeAsync(ProbeContext context, ApiEndpoint endpoint, CancellationToken cancellationToken);
}
