namespace Feintlane;

/// <summary>An environment variable a proof's <c>curl</c> command reads a credential from.</summary>
/// <param name="Name">The variable's name, such as <c>FEINTLANE_ALICE</c>.</param>
/// <param name="Description">What to put in it, such as "alice's bearer token".</param>
public sealed record ProofVariable(string Name, string Description)
{
    /// <summary>
    /// The variable that goes with an identity: <c>FEINTLANE_</c> and its name in capitals, with <c>_</c> for <c>-</c>. Use it
    /// to read a credential from the same variable the proofs read it from.
    /// </summary>
    /// <param name="identity">The identity's name, such as <c>alice</c>.</param>
    /// <returns>The variable's name, such as <c>FEINTLANE_ALICE</c>.</returns>
    public static string NameFor(string identity)
    {
        ArgumentNullException.ThrowIfNull(identity);

        return "FEINTLANE_" + identity.ToUpperInvariant().Replace('-', '_');
    }
}
