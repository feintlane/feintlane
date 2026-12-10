using System.Text;
using Feintlane.Engine;

namespace Feintlane.Findings;

/// <summary>
/// Writes an exchange's request as a <c>curl</c> command for a POSIX shell (sh, bash, zsh) that sends the same request:
/// the same method, URL, headers and body, and the identity's credential read from an environment variable.
/// </summary>
internal static class CurlCommand
{
    private const string Authorization = "Authorization";

    public static (string Command, IReadOnlyList<ProofVariable> Variables, bool Complete) For(HttpExchange exchange, Identity identity, SecretMasker masker)
    {
        ArgumentNullException.ThrowIfNull(exchange);
        ArgumentNullException.ThrowIfNull(identity);
        ArgumentNullException.ThrowIfNull(masker);

        var request = exchange.Request;
        var credential = identity.Credential;
        var arguments = new List<List<ShellPiece>> { Literal("curl"), Literal("-i") };
        var complete = true;

        void Add(params string[] texts)
        {
            foreach (var text in texts)
            {
                arguments.Add(masker.Split(text, out var whole));
                complete &= whole;
            }
        }

        if (request.Method == "HEAD")
            Add("--head");
        else if (request.Method != "GET" || request.Body is not null)
            Add("-X", request.Method);

        // The engine adds a credential to the URL, a header or the cookie in the same way; the curl does it here too.
        var url = exchange.Url.AbsoluteUri;
        if (credential?.Location == CredentialLocation.Query)
            url += $"{(exchange.Url.Query.Length == 0 ? '?' : '&')}{Uri.EscapeDataString(credential.Name)}={masker.SecretPartOf(credential)}";

        Add(url, "-A", ProductInfo.UserAgent);

        var setsHeader = request.Headers.Select(header => header.Key).ToHashSet(StringComparer.OrdinalIgnoreCase);
        if (credential?.Location == CredentialLocation.Header && !setsHeader.Contains(credential.Name))
            Add("-H", $"{credential.Name}: {credential.Value.Reveal()}");

        var cookies = new List<string>();
        if (credential?.Location == CredentialLocation.Cookie)
            cookies.Add($"{credential.Name}={credential.Value.Reveal()}");

        foreach (var (name, value) in request.Headers)
        {
            if (name.Equals("Cookie", StringComparison.OrdinalIgnoreCase))
                cookies.Add(value);
            else
                Add("-H", $"{name}: {value}");
        }

        if (cookies.Count > 0)
            Add("-H", $"Cookie: {string.Join("; ", cookies)}");

        if (request.Body is not null)
        {
            if (!setsHeader.Contains("Content-Type"))
                Add("-H", $"Content-Type: {request.MediaType ?? Mapping.MediaTypes.Json}");

            Add("--data-raw", request.Body);
        }

        var used = arguments.SelectMany(pieces => pieces).Where(piece => piece.IsVariable).Select(piece => piece.Text).Distinct().ToList();
        var variables = used.Select(name => masker.VariableByName(name)).ToList();
        return (string.Join(' ', arguments.Select(Word)), variables, complete);
    }

    private static List<ShellPiece> Literal(string text) => [new(text, IsVariable: false)];

    // Text either side of a masked piece is one literal again, so it is quoted once: 'Bearer ****.e30.****'.
    private static List<ShellPiece> Merged(List<ShellPiece> pieces)
    {
        var merged = new List<ShellPiece>(pieces.Count);
        foreach (var piece in pieces)
        {
            if (!piece.IsVariable && merged.Count > 0 && !merged[^1].IsVariable)
                merged[^1] = new(merged[^1].Text + piece.Text, IsVariable: false);
            else
                merged.Add(piece);
        }

        return merged;
    }

    /// <summary>One shell word: literal text in single quotes, each variable in double quotes, side by side.</summary>
    private static string Word(List<ShellPiece> pieces)
    {
        var word = new StringBuilder();
        foreach (var piece in Merged(pieces))
        {
            if (piece.IsVariable)
                word.Append("\"$").Append(piece.Text).Append('"');
            else if (piece.Text.Length > 0 && piece.Text.All(IsPlain))
                word.Append(piece.Text);
            else
                word.Append('\'').Append(piece.Text.Replace("'", "'\\''", StringComparison.Ordinal)).Append('\'');
        }

        return word.Length == 0 ? "''" : word.ToString();
    }

    // Characters a shell never treats specially inside a word.
    private static bool IsPlain(char character) => char.IsAsciiLetterOrDigit(character) || character is '-' or '_' or '.' or '/' or ':' or ',' or '+' or '@' or '%';
}
