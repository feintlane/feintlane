namespace Feintlane.Findings;

/// <summary>What every finding of one attack shares: its id, its risk, its severity and the title of what it finds.</summary>
internal sealed record AttackDescriptor(string Id, ApiRisk Risk, Severity Severity, string Title);
