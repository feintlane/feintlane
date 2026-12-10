using System.Text;
using Feintlane.Engine;

namespace Feintlane.Findings;

/// <summary>
/// Finds the scan's credentials in any text and keeps them out of it. A whole credential becomes a reference to the
/// environment variable a proof reads it from, so the proof still works; a piece of one, such as the claims or the
/// signature of a token, becomes <see cref="Secret.Mask"/>.
/// </summary>
internal sealed class SecretMasker
{
    // A token's dot-separated segment this long is specific to it; shorter ones, such as "e30", are common to many.
    private const int MinimumSegmentLength = 16;

    private readonly List<(string Value, ShellPiece Replacement)> secrets = [];
    private readonly Dictionary<string, ProofVariable> variables = new(StringComparer.Ordinal);

    public SecretMasker(IEnumerable<Identity> identities)
    {
        ArgumentNullException.ThrowIfNull(identities);

        foreach (var identity in identities)
        {
            if (identity.Credential is not { } credential)
                continue;

            var name = VariableName(identity.Name);
            var secret = SecretPart(credential);
            variables[name] = new ProofVariable(name, Describe(identity.Name, credential));
            secrets.Add((secret, new(name, IsVariable: true)));

            // A token's first segment is its header, such as {"alg":"HS256"}: public, and the same in every token. The
            // segments after it are what make the token this user's.
            foreach (var segment in secret.Split('.').Skip(1))
            {
                if (segment.Length >= MinimumSegmentLength)
                    secrets.Add((segment, new(Secret.Mask, IsVariable: false)));
            }
        }

        // The longest first, so a whole token is replaced before any of its segments is.
        secrets.Sort((left, right) => right.Value.Length.CompareTo(left.Value.Length));
    }

    /// <summary>The variable a proof reads <paramref name="identity"/>'s credential from: <c>FEINTLANE_ALICE</c>.</summary>
    public static string VariableName(string identity) =>
        "FEINTLANE_" + identity.ToUpperInvariant().Replace('-', '_');

    /// <summary>
    /// The part of a credential that is secret: the token after <c>Bearer</c> or <c>Basic</c>, or the whole value of a key.
    /// </summary>
    public static string SecretPart(Credential credential)
    {
        ArgumentNullException.ThrowIfNull(credential);

        var value = credential.Value.Reveal();
        var space = value.IndexOf(' ', StringComparison.Ordinal);
        return credential.Location == CredentialLocation.Header && credential.Name.Equals("Authorization", StringComparison.OrdinalIgnoreCase) && space > 0
            ? value[(space + 1)..]
            : value;
    }

    public ProofVariable VariableByName(string name) => variables[name];

    /// <summary>The secret part of <paramref name="credential"/>, so <see cref="Split"/> turns it into its variable.</summary>
    public string SecretPartOf(Credential credential) => SecretPart(credential);

    /// <summary>
    /// <paramref name="text"/> cut where a credential appears. <paramref name="complete"/> is <see langword="false"/> when
    /// a piece of a credential had to be masked, so the text can no longer be rebuilt from the variables.
    /// </summary>
    public List<ShellPiece> Split(string text, out bool complete)
    {
        ArgumentNullException.ThrowIfNull(text);

        complete = true;
        var pieces = new List<ShellPiece> { new(text, IsVariable: false) };
        foreach (var (value, replacement) in secrets)
        {
            var next = new List<ShellPiece>(pieces.Count);
            foreach (var piece in pieces)
            {
                if (piece.IsVariable || piece.Text == Secret.Mask || !piece.Text.Contains(value, StringComparison.Ordinal))
                {
                    next.Add(piece);
                    continue;
                }

                var parts = piece.Text.Split(value);
                for (var index = 0; index < parts.Length; index++)
                {
                    if (index > 0)
                    {
                        next.Add(replacement);
                        complete &= replacement.IsVariable;
                    }

                    if (parts[index].Length > 0)
                        next.Add(new(parts[index], IsVariable: false));
                }
            }

            pieces = next;
        }

        return pieces;
    }

    /// <summary><paramref name="text"/> to show: a credential as <c>${FEINTLANE_ALICE}</c>, a piece of one as <c>****</c>.</summary>
    public string Mask(string text)
    {
        var masked = new StringBuilder(text.Length);
        foreach (var piece in Split(text, out _))
            masked.Append(piece.IsVariable ? $"${{{piece.Text}}}" : piece.Text);

        return masked.ToString();
    }

    private static string Describe(string identity, Credential credential) => credential.Location switch
    {
        CredentialLocation.Header when credential.Name.Equals("Authorization", StringComparison.OrdinalIgnoreCase)
            => $"the token of identity '{identity}', without its scheme (Bearer or Basic)",
        CredentialLocation.Header => $"the value of the {credential.Name} header of identity '{identity}'",
        CredentialLocation.Query => $"the value of the {credential.Name} query parameter of identity '{identity}', URL-encoded",
        _ => $"the value of the {credential.Name} cookie of identity '{identity}'"
    };
}
