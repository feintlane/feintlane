using System.Globalization;
using System.Text.Encodings.Web;
using System.Text.Json;

namespace Feintlane.Reports;

/// <summary>
/// Writes the whole result as JSON, for scripts, dashboards and comparing one scan with the next. The format is
/// described in <c>docs/reports.md</c>; <see cref="FormatVersion"/> changes when a field is removed or changes meaning.
/// </summary>
public sealed class JsonReportWriter : IReportWriter
{
    // A report is a file people read, never embedded in a page: quotes and apostrophes stay as they are.
    /// <summary>The version of the report's format, written as <c>formatVersion</c>.</summary>
    public const int FormatVersion = 1;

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
        json.WriteStartObject();
        json.WriteNumber("formatVersion", FormatVersion);
        json.WriteStartObject("tool");
        json.WriteString("name", "Feintlane");
        json.WriteString("version", ProductInfo.Version);
        json.WriteEndObject();
        json.WriteBoolean("succeeded", result.Succeeded);

        json.WriteStartArray("errors");
        foreach (var error in result.Errors)
        {
            json.WriteStartObject();
            json.WriteString("code", error.Code);
            json.WriteString("message", error.Message);
            json.WriteEndObject();
        }

        json.WriteEndArray();

        if (result.Succeeded)
            WriteScan(json, result);

        json.WriteEndObject();
    }

    private static void WriteScan(Utf8JsonWriter json, ScanResult result)
    {
        json.WriteBoolean("complete", result.Complete);
        json.WriteString("startedAt", result.StartedAt.ToString("O", CultureInfo.InvariantCulture));
        json.WriteNumber("durationMs", (long)result.Duration.TotalMilliseconds);
        json.WriteStartObject("api");
        json.WriteString("title", result.ApiTitle);
        json.WriteString("document", result.Document);
        json.WriteNumber("endpoints", result.EndpointCount);
        json.WriteEndObject();
        json.WriteString("target", result.Target);

        var traffic = result.Traffic;
        json.WriteStartObject("traffic");
        json.WriteNumber("requestBudget", traffic.RequestBudget);
        json.WriteNumber("sent", traffic.Sent);
        json.WriteNumber("timedOut", traffic.TimedOut);
        json.WriteNumber("failed", traffic.Failed);
        json.WriteNumber("notSentInSafeMode", traffic.NotSentInSafeMode);
        json.WriteNumber("notSentOverBudget", traffic.NotSentOverBudget);
        json.WriteEndObject();

        json.WriteStartArray("warnings");
        foreach (var warning in result.Warnings)
            json.WriteStringValue(warning);

        json.WriteEndArray();

        json.WriteStartArray("findings");
        foreach (var finding in result.Findings)
            WriteFinding(json, finding);

        json.WriteEndArray();

        json.WriteStartArray("notTested");
        foreach (var attack in result.NotTested)
        {
            json.WriteStartObject();
            json.WriteString("attackId", attack.AttackId);
            json.WriteString("reason", attack.Reason);
            json.WriteString("why", attack.Why);
            json.WriteString("fix", attack.Fix);
            json.WriteStartArray("endpoints");
            foreach (var endpoint in attack.Endpoints)
                json.WriteStringValue(endpoint);

            json.WriteEndArray();
            json.WriteEndObject();
        }

        json.WriteEndArray();
    }

    private static void WriteFinding(Utf8JsonWriter json, Finding finding)
    {
        json.WriteStartObject();
        json.WriteString("attackId", finding.AttackId);
        json.WriteString("title", finding.Title);
        json.WriteString("risk", RiskNames.Id(finding.Risk));
        json.WriteString("riskName", finding.Risk.ToString());
        json.WriteString("severity", finding.Severity.ToString().ToLowerInvariant());
        json.WriteString("endpoint", finding.Endpoint);
        json.WriteString("identity", finding.Identity);
        json.WriteString("evidence", finding.Evidence);

        var proof = finding.Proof;
        json.WriteStartObject("proof");
        json.WriteString("curl", proof.Curl);
        json.WriteBoolean("curlIsComplete", proof.CurlIsComplete);
        json.WriteStartArray("variables");
        foreach (var variable in proof.Variables)
        {
            json.WriteStartObject();
            json.WriteString("name", variable.Name);
            json.WriteString("description", variable.Description);
            json.WriteEndObject();
        }

        json.WriteEndArray();
        json.WriteNumber("statusCode", proof.StatusCode);
        json.WriteStartArray("responseHeaders");
        foreach (var (name, value) in proof.ResponseHeaders)
        {
            json.WriteStartObject();
            json.WriteString("name", name);
            json.WriteString("value", value);
            json.WriteEndObject();
        }

        json.WriteEndArray();
        json.WriteString("responseExcerpt", proof.ResponseExcerpt);
        json.WriteBoolean("responseTruncated", proof.ResponseTruncated);
        json.WriteEndObject();

        json.WriteEndObject();
    }
}
