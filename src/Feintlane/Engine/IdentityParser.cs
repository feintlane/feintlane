using System.Globalization;
using System.Text.RegularExpressions;

namespace Feintlane.Engine;

/// <summary>
/// Reads identities as the user gives them: <c>--auth &lt;credential&gt;</c> for one identity named
/// <see cref="DefaultName"/>, <c>--identity &lt;name&gt;=&lt;credential&gt;</c> for each of several, and <c>--admin</c> in the same form for an admin. A credential is
/// <c>Bearer &lt;token&gt;</c>, <c>Basic &lt;credentials&gt;</c>, a bare token (sent as a bearer token),
/// <c>header:&lt;Name&gt;=&lt;value&gt;</c>, <c>query:&lt;name&gt;=&lt;value&gt;</c> or <c>cookie:&lt;name&gt;=&lt;value&gt;</c>.
/// An error names the identity by its name or position, never by its credential.
/// </summary>
internal static partial class IdentityParser
{
    public const string DefaultName = "default";

    private const string AuthorizationHeader = "Authorization";

    /// <summary>The anonymous identity first, then the ones given, in order, and the admin last.</summary>
    public static IReadOnlyList<Identity> Parse(string? auth, IReadOnlyList<string> identities, string? admin = null)
    {
        ArgumentNullException.ThrowIfNull(identities);

        var parsed = new List<Identity> { Identity.Anonymous };
        if (auth is not null)
            parsed.Add(new Identity(DefaultName, Credential(auth, "--auth")));

        for (var index = 0; index < identities.Count; index++)
            Add(Named(identities[index], string.Create(CultureInfo.InvariantCulture, $"identity {index + 1} (--identity)")));

        if (admin is not null)
        {
            var identity = Named(admin, "the admin (--admin)") with { IsAdmin = true };

            // An admin who is also an ordinary user gets the admin's answer everywhere, which would look like a hole.
            if (parsed.FirstOrDefault(existing => existing.Credential?.Value.Reveal() == identity.Credential!.Value.Reveal()) is { } same)
                throw new FeintlaneException(ErrorCatalog.AdminIsOrdinaryUser(identity.Name, same.Name));

            Add(identity);
        }

        return parsed;

        void Add(Identity identity)
        {
            if (parsed.Any(existing => string.Equals(existing.Name, identity.Name, StringComparison.OrdinalIgnoreCase)))
                throw new FeintlaneException(ErrorCatalog.IdentityNameRepeated(identity.Name));

            parsed.Add(identity);
        }
    }

    private static Identity Named(string text, string label)
    {
        ArgumentNullException.ThrowIfNull(text);

        var separator = text.IndexOf('=', StringComparison.Ordinal);
        if (separator <= 0)
            throw new FeintlaneException(ErrorCatalog.IdentityNameInvalid(label));

        var name = text[..separator].Trim();
        if (!Name().IsMatch(name) || string.Equals(name, Identity.AnonymousName, StringComparison.OrdinalIgnoreCase))
            throw new FeintlaneException(ErrorCatalog.IdentityNameInvalid(label));

        return new Identity(name, Credential(text[(separator + 1)..], $"identity '{name}'"));
    }

    private static Credential Credential(string text, string label)
    {
        var value = text.Trim();

        foreach (var (prefix, location) in new[] { ("header:", CredentialLocation.Header), ("query:", CredentialLocation.Query), ("cookie:", CredentialLocation.Cookie) })
        {
            if (!value.StartsWith(prefix, StringComparison.OrdinalIgnoreCase))
                continue;

            var pair = value[prefix.Length..];
            var separator = pair.IndexOf('=', StringComparison.Ordinal);
            var name = separator > 0 ? pair[..separator].Trim() : string.Empty;
            var secret = separator > 0 ? pair[(separator + 1)..].Trim() : string.Empty;
            if (!Token().IsMatch(name) || secret.Length == 0 || secret.Any(char.IsControl))
                throw new FeintlaneException(ErrorCatalog.IdentityMalformed(label));

            return new Credential(location, name, new Secret(secret));
        }

        var space = value.IndexOf(' ', StringComparison.Ordinal);
        var scheme = space < 0 ? null : value[..space];
        var token = space < 0 ? value : value[(space + 1)..].Trim();
        // "Bearer" alone is a scheme without its token, not a token.
        if (token.Length == 0 || token.Any(character => char.IsControl(character) || char.IsWhiteSpace(character))
            || (scheme is not null && !Token().IsMatch(scheme))
            || (scheme is null && (token.Equals("Bearer", StringComparison.OrdinalIgnoreCase) || token.Equals("Basic", StringComparison.OrdinalIgnoreCase))))
        {
            throw new FeintlaneException(ErrorCatalog.IdentityMalformed(label));
        }

        return new Credential(CredentialLocation.Header, AuthorizationHeader, new Secret($"{scheme ?? "Bearer"} {token}"));
    }

    [GeneratedRegex("^[A-Za-z0-9][A-Za-z0-9_-]{0,31}$")]
    private static partial Regex Name();

    // An HTTP token (RFC 9110): the characters a header name, a scheme or a cookie name may use.
    [GeneratedRegex(@"^[!#$%&'*+.^_`|~0-9A-Za-z-]+$")]
    private static partial Regex Token();
}
