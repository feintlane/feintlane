namespace Feintlane.Probes;

/// <summary>
/// What a run of the attacks proved, what it could not test, and whether it was cancelled before every attack finished.
/// </summary>
internal sealed record ProbeRun(IReadOnlyList<Finding> Findings, IReadOnlyList<UntestedAttack> NotTested, bool Cancelled);
