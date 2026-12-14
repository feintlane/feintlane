using System.Globalization;
using System.Security.Cryptography;
using System.Text;
using System.Text.Encodings.Web;
using System.Text.Json;
using Feintlane.Probes;

namespace Feintlane.Reports;

/// <summary>
/// Writes SARIF 2.1.0, the format GitHub code scanning and most security dashboards read. Each finding points at its
/// path in the OpenAPI document, the closest thing to a source line an API scan has.
/// </summary>
public sealed class SarifReportWriter : IReportWriter
{
    private const string InformationUri = "https://github.com/feintlane/feintlane";

    // GitHub code scanning reads a rule's "security-severity" as a CVSS-like score to rank alerts.
    private static readonly Dictionary<Severity, string> SecuritySeverity = new()
    {
        [Severity.Critical] = "9.5",
        [Severity.High] = "8.0",
        [Severity.Medium] = "5.5",
        [Severity.Low] = "3.0",
        [Severity.Info] = "0.0"
    };

    /// <inheritdoc/>
    public async Task WriteAsync(ScanResult result, Stream destination, CancellationToken cancellationToken)
    {
        ArgumentNullException.ThrowIfNull(result);
        ArgumentNullException.ThrowIfNull(destination);

        await using var json = new Utf8JsonWriter(destination, new JsonWriterOptions { Indented = true, NewLine = "\n", Encoder = JavaScriptEncoder.UnsafeRelaxedJsonEscaping });
        Write(json, result);
        await json.FlushAsync(cancellationToken).ConfigureAwait(false);
    }

    private static void Write(Utf8JsonWriter json, ScanResult result)
    {
        var attacks = ProbeCatalog.All.Select(probe => probe.Attack).OrderBy(attack => attack.Id, StringComparer.Ordinal).ToList();
        var ruleIndex = attacks.Select((attack, index) => (attack.Id, index)).ToDictionary(entry => entry.Id, entry => entry.index, StringComparer.Ordinal);

        json.WriteStartObject();
        json.WriteString("version", "2.1.0");
        json.WriteStartArray("runs");
        json.WriteStartObject();

        json.WriteStartObject("tool");
        json.WriteStartObject("driver");
        json.WriteString("name", "Feintlane");
        json.WriteString("semanticVersion", ProductInfo.Version);
        json.WriteString("informationUri", InformationUri);
        json.WriteStartArray("rules");
        foreach (var attack in attacks)
            WriteRule(json, attack);

        json.WriteEndArray();
        json.WriteEndObject();
        json.WriteEndObject();

        WriteInvocation(json, result, ruleIndex);

        json.WriteStartArray("results");
        foreach (var finding in result.Findings)
            WriteResult(json, finding, result, ruleIndex);

        json.WriteEndArray();

        json.WriteEndObject();
        json.WriteEndArray();
        json.WriteEndObject();
    }

    private static void WriteRule(Utf8JsonWriter json, Findings.AttackDescriptor attack)
    {
        var help = RiskNames.HelpUri(attack.Id);
        json.WriteStartObject();
        json.WriteString("id", attack.Id);
        json.WriteStartObject("shortDescription");
        json.WriteString("text", attack.Title);
        json.WriteEndObject();
        json.WriteStartObject("fullDescription");
        json.WriteString("text", $"{attack.Title} ({RiskNames.Id(attack.Risk)}, {attack.Risk})");
        json.WriteEndObject();
        json.WriteString("helpUri", help);
        json.WriteStartObject("help");
        json.WriteString("text", $"{attack.Title} What proves it and how to fix it: {help}");
        json.WriteString("markdown", $"{attack.Title}\n\n[What proves it and how to fix it]({help})");
        json.WriteEndObject();
        json.WriteStartObject("defaultConfiguration");
        json.WriteString("level", Level(attack.Severity));
        json.WriteEndObject();
        json.WriteStartObject("properties");
        json.WriteStartArray("tags");
        json.WriteStringValue("security");
        json.WriteStringValue(RiskNames.Id(attack.Risk));
        json.WriteEndArray();
        json.WriteString("security-severity", SecuritySeverity[attack.Severity]);
        json.WriteString("precision", "very-high");
        json.WriteEndObject();
        json.WriteEndObject();
    }

    private static void WriteInvocation(Utf8JsonWriter json, ScanResult result, Dictionary<string, int> ruleIndex)
    {
        json.WriteStartArray("invocations");
        json.WriteStartObject();
        json.WriteBoolean("executionSuccessful", result.Succeeded && result.Complete);
        json.WriteStartArray("toolExecutionNotifications");
        foreach (var error in result.Errors)
        {
            json.WriteStartObject();
            json.WriteString("level", "error");
            json.WriteStartObject("descriptor");
            json.WriteString("id", error.Code);
            json.WriteEndObject();
            json.WriteStartObject("message");
            json.WriteString("text", error.Message);
            json.WriteEndObject();
            json.WriteEndObject();
        }

        // An attack that could not run is a warning about the scan, not a result: it proves nothing about the API.
        foreach (var attack in result.NotTested)
        {
            json.WriteStartObject();
            json.WriteString("level", "warning");
            json.WriteStartObject("descriptor");
            json.WriteString("id", attack.Reason);
            json.WriteEndObject();
            json.WriteStartObject("associatedRule");
            json.WriteString("id", attack.AttackId);
            if (ruleIndex.TryGetValue(attack.AttackId, out var index))
                json.WriteNumber("index", index);

            json.WriteEndObject();
            json.WriteStartObject("message");
            json.WriteString("text", $"{attack.AttackId} could not run on {string.Join(", ", attack.Endpoints)}. {attack.Why} {attack.Fix}");
            json.WriteEndObject();
            json.WriteStartObject("properties");
            json.WriteStartArray("endpoints");
            foreach (var endpoint in attack.Endpoints)
                json.WriteStringValue(endpoint);

            json.WriteEndArray();
            json.WriteEndObject();
            json.WriteEndObject();
        }

        json.WriteEndArray();
        json.WriteEndObject();
        json.WriteEndArray();
    }

    private static void WriteResult(Utf8JsonWriter json, Finding finding, ScanResult result, Dictionary<string, int> ruleIndex)
    {
        json.WriteStartObject();
        json.WriteString("ruleId", finding.AttackId);
        if (ruleIndex.TryGetValue(finding.AttackId, out var index))
            json.WriteNumber("ruleIndex", index);

        json.WriteString("level", Level(finding.Severity));
        json.WriteStartObject("message");
        json.WriteString("text", $"{finding.Endpoint}: {finding.Title} {finding.Evidence} Reproduce it with: {finding.Proof.Curl}");
        json.WriteEndObject();

        json.WriteStartArray("locations");
        json.WriteStartObject();
        json.WriteStartObject("physicalLocation");
        json.WriteStartObject("artifactLocation");
        json.WriteString("uri", DocumentUri(result.Document));
        json.WriteEndObject();
        var path = finding.Endpoint[(finding.Endpoint.IndexOf(' ', StringComparison.Ordinal) + 1)..];
        if (result.PathLines.TryGetValue(path, out var line))
        {
            json.WriteStartObject("region");
            json.WriteNumber("startLine", line);
            json.WriteEndObject();
        }

        json.WriteEndObject();
        json.WriteStartArray("logicalLocations");
        json.WriteStartObject();
        json.WriteString("fullyQualifiedName", finding.Endpoint);
        json.WriteString("kind", "resource");
        json.WriteEndObject();
        json.WriteEndArray();
        json.WriteEndObject();
        json.WriteEndArray();

        // Stable across scans, so a code scanning alert stays one alert until the hole is fixed.
        json.WriteStartObject("partialFingerprints");
        json.WriteString("feintlaneFinding/v1", Fingerprint(finding));
        json.WriteEndObject();

        json.WriteStartObject("properties");
        json.WriteString("identity", finding.Identity);
        json.WriteString("curl", finding.Proof.Curl);
        json.WriteBoolean("curlIsComplete", finding.Proof.CurlIsComplete);
        json.WriteNumber("statusCode", finding.Proof.StatusCode);
        json.WriteEndObject();
        json.WriteEndObject();
    }

    private static string Level(Severity severity) => severity switch
    {
        Severity.Critical or Severity.High => "error",
        Severity.Medium => "warning",
        _ => "note"
    };

    private static string Fingerprint(Finding finding) =>
        Convert.ToHexStringLower(SHA256.HashData(Encoding.UTF8.GetBytes($"{finding.AttackId}|{finding.Endpoint}")))[..32];

    /// <summary>A URL as it is; a file path as a URI reference, relative when it was given relative, so code scanning finds it in the repository.</summary>
    private static string DocumentUri(string document)
    {
        if (Uri.TryCreate(document, UriKind.Absolute, out var url) && (url.Scheme == Uri.UriSchemeHttp || url.Scheme == Uri.UriSchemeHttps))
            return document;

        if (Path.IsPathRooted(document))
            return new Uri(Path.GetFullPath(document)).AbsoluteUri;

        var relative = document.Replace('\\', '/');
        if (relative.StartsWith("./", StringComparison.Ordinal))
            relative = relative[2..];

        return string.Join('/', relative.Split('/').Select(Uri.EscapeDataString));
    }
}
