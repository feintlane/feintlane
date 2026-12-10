using Feintlane.Tests.Samples;

namespace Feintlane.Tests.Scanning;

/// <summary>Scans the sample API in this process through the public scanner.</summary>
internal static class SampleApiTarget
{
    public const string Document = "http://localhost/openapi/v1.json";

    public static ScanOptions Options(VulnApiHost api, string document = Document) => new()
    {
        Document = document,
        Target = "http://localhost",
        Auth = $"Bearer {api.Token("alice", TimeSpan.FromHours(1))}",
        Identities = [$"expired=Bearer {api.Token("alice", TimeSpan.FromHours(-1))}"]
    };

    public static Task<ScanResult> ScanAsync(VulnApiHost api, ScanOptions options, HttpMessageHandler? handler = null, CancellationToken cancellationToken = default) =>
        FeintlaneScanner.ScanAsync(options, handler ?? api.CreateHandler(), TimeProvider.System, cancellationToken);
}
