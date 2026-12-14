using System.Text;
using System.Text.Json;

namespace Feintlane.Tests.Samples;

/// <summary>
/// What a scan of the sample, with the identities its README gives, could not test: <c>expected-untested.json</c>. Unlike
/// the findings, no marker says it; the file is written from a scan and read in review, so that a change to what a scan
/// can test shows up in the diff.
/// </summary>
internal static class ExpectedUntested
{
    public const string FileName = "expected-untested.json";

    public static string Path { get; } = System.IO.Path.Combine(ExpectedFindings.Folder, FileName);

    public static string Generate(IReadOnlyList<UntestedAttack> notTested)
    {
        using var stream = new MemoryStream();
        using (var json = new Utf8JsonWriter(stream, new JsonWriterOptions { Indented = true, NewLine = "\n" }))
        {
            json.WriteStartObject();
            json.WriteString("description",
                "Written from a scan of this API by NotTestedTests, with the identities and options in README.md. "
                + "Run the tests with FEINTLANE_WRITE_EXPECTED=1 to write it, and read the diff: every entry is an attack that could not run on those endpoints, and why.");
            json.WriteStartArray("notTested");
            foreach (var attack in notTested)
            {
                json.WriteStartObject();
                json.WriteString("attack", attack.AttackId);
                json.WriteString("reason", attack.Reason);
                json.WriteStartArray("endpoints");
                foreach (var endpoint in attack.Endpoints)
                    json.WriteStringValue(endpoint);

                json.WriteEndArray();
                json.WriteEndObject();
            }

            json.WriteEndArray();
            json.WriteEndObject();
        }

        return Encoding.UTF8.GetString(stream.ToArray()) + "\n";
    }
}
