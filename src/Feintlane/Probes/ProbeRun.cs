namespace Feintlane.Probes;

/// <summary>What a run of the attacks proved, and whether it was cancelled before every attack finished.</summary>
internal sealed record ProbeRun(IReadOnlyList<Finding> Findings, bool Cancelled);
