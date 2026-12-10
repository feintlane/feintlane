using System.Globalization;

namespace VulnApi;

/// <summary>
/// The tokens a scan of this run needs: the signing key is new on every start, so they are made and shown on start. A
/// valid one for the identity <c>default</c>, and an expired one to test that expired tokens are refused.
/// </summary>
internal static class SampleTokens
{
    public const string Subject = "alice";

    /// <summary>The configuration key of a file to write the tokens to, for scripts such as CI.</summary>
    public const string FileKey = "TokenFile";

    private static readonly TimeSpan Lifetime = TimeSpan.FromHours(8);

    public static void Announce(WebApplication app, int port)
    {
        var tokens = app.Services.GetRequiredService<BearerTokens>();
        var valid = tokens.Issue(Subject, Lifetime);
        var expired = tokens.Issue(Subject, -Lifetime);

        // GitHub Actions reads NAME=value lines from $GITHUB_ENV; the same lines work as a .env file.
        if (app.Configuration[FileKey] is { Length: > 0 } file)
            File.WriteAllText(file, $"FEINTLANE_AUTH=Bearer {valid}\nFEINTLANE_EXPIRED_TOKEN=Bearer {expired}\n");

        var url = string.Create(CultureInfo.InvariantCulture, $"http://127.0.0.1:{port}");
        Console.WriteLine($"""

            Tokens for this run (the signing key is new on every start):
              valid, for {Subject}:    Bearer {valid}
              expired, for {Subject}:  Bearer {expired}

            Scan it with:
              feintlane scan --spec {url}/openapi/v1.json --target {url} --auth "Bearer {valid}" --identity "expired=Bearer {expired}"

            """);
    }
}
