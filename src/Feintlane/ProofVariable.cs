namespace Feintlane;

/// <summary>An environment variable a proof's <c>curl</c> command reads a credential from.</summary>
/// <param name="Name">The variable's name, such as <c>FEINTLANE_ALICE</c>.</param>
/// <param name="Description">What to put in it, such as "alice's bearer token".</param>
public sealed record ProofVariable(string Name, string Description);
