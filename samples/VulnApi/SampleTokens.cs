using System.Globalization;

namespace VulnApi;

/// <summary>
/// The tokens a scan of this run needs: the signing key is new on every start, so they are made and shown on start. One
/// for each of two users, so one can try to read the other's objects, one for the admin whose endpoints they try to call,
/// and an expired one to test that it is refused.
/// </summary>
internal static class SampleTokens
{
    /// <summary>The configuration key of a file to write the tokens to, for scripts such as CI.</summary>
    public const string FileKey = "TokenFile";

    private static readonly TimeSpan Lifetime = TimeSpan.FromHours(8);

    public static void Announce(WebApplication app, int port)
    {
        var tokens = app.Services.GetRequiredService<BearerTokens>();
        var valid = tokens.Issue(SampleUsers.Alice, Lifetime);
        var other = tokens.Issue(SampleUsers.Bob, Lifetime);
        var admin = tokens.Issue(SampleUsers.Admin, Lifetime);
        var expired = tokens.Issue(SampleUsers.Alice, -Lifetime);

        // GitHub Actions reads NAME=value lines from $GITHUB_ENV; the same lines work as a .env file. The names are the ones
        // --identity bob and the other names read, and the proofs of a finding read them too: a token without its scheme.
        if (app.Configuration[FileKey] is { Length: > 0 } file)
            File.WriteAllText(file, $"FEINTLANE_AUTH=Bearer {valid}\nFEINTLANE_BOB={other}\nFEINTLANE_ADMIN={admin}\nFEINTLANE_EXPIRED={expired}\n");

        var url = string.Create(CultureInfo.InvariantCulture, $"http://127.0.0.1:{port}");
        Console.WriteLine($"""

            Tokens for this run (the signing key is new on every start):
              {SampleUsers.Alice}:           Bearer {valid}
              {SampleUsers.Bob}:             Bearer {other}
              {SampleUsers.Admin}:           Bearer {admin}
              {SampleUsers.Alice}, expired:  Bearer {expired}

            Scan it with:
              feintlane scan --spec {url}/openapi/v1.json --target {url} --auth "Bearer {valid}" --identity "bob=Bearer {other}" --identity "expired=Bearer {expired}" --admin "admin=Bearer {admin}" --admin-only "/operations/*" --shared "/articles/*"

            """);
    }
}
