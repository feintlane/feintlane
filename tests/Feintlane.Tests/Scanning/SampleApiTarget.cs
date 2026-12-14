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
        Auth = api.Auth(),
        Identities = api.OtherIdentities(),
        Admin = api.Admin(),
        AdminOnly = [VulnApiHost.AdminOnly],
        Shared = [VulnApiHost.Shared]
    };

    public static Task<ScanResult> ScanAsync(VulnApiHost api, ScanOptions options, HttpMessageHandler? handler = null, CancellationToken cancellationToken = default) =>
        FeintlaneScanner.ScanAsync(options, handler ?? api.CreateHandler(), TimeProvider.System, cancellationToken);
}
