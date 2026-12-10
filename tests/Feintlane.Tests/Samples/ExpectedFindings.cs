using System.Text;
using System.Text.Json;
using System.Text.RegularExpressions;

namespace Feintlane.Tests.Samples;

/// <summary>
/// Reads the <c>FEINT-EXPECT</c> and <c>FEINT-SAFE</c> markers in the sample's code and writes them as
/// <c>expected-findings.json</c>: the list a scan of the sample must match exactly.
/// </summary>
internal static partial class ExpectedFindings
{
    public const string FileName = "expected-findings.json";

    public static string Folder { get; } = RepositoryFiles.Path("samples", "VulnApi");

    public static IReadOnlyList<Marker> Markers() =>
        Directory.GetFiles(Folder, "*.cs", SearchOption.AllDirectories)
            .Where(file => !file.Contains($"{Path.DirectorySeparatorChar}obj{Path.DirectorySeparatorChar}", StringComparison.Ordinal)
                && !file.Contains($"{Path.DirectorySeparatorChar}bin{Path.DirectorySeparatorChar}", StringComparison.Ordinal))
            .SelectMany(File.ReadLines)
            .Select(line => MarkerLine().Match(line))
            .Where(match => match.Success)
            .Select(match => new Marker(match.Groups["kind"].Value == "EXPECT", match.Groups["attack"].Value, match.Groups["method"].Value, match.Groups["path"].Value))
            .Order()
            .ToList();

    public static string Generate()
    {
        var markers = Markers();
        using var stream = new MemoryStream();
        using (var json = new Utf8JsonWriter(stream, new JsonWriterOptions { Indented = true, NewLine = "\n" }))
        {
            json.WriteStartObject();
            json.WriteString("description",
                "Generated from the FEINT-EXPECT and FEINT-SAFE markers in this folder by ExpectedFindingsTests. Do not edit by hand. "
                + "A scan of this API must report every finding listed here and nothing else; the safe twins are the endpoints each attack must leave alone.");
            Write(json, "findings", markers.Where(marker => marker.IsHole));
            Write(json, "safeTwins", markers.Where(marker => !marker.IsHole));
            json.WriteEndObject();
        }

        return Encoding.UTF8.GetString(stream.ToArray()) + "\n";
    }

    private static void Write(Utf8JsonWriter json, string name, IEnumerable<Marker> markers)
    {
        json.WriteStartArray(name);
        foreach (var marker in markers)
        {
            json.WriteStartObject();
            json.WriteString("attack", marker.Attack);
            json.WriteString("method", marker.Method);
            json.WriteString("path", marker.Path);
            json.WriteEndObject();
        }

        json.WriteEndArray();
    }

    [GeneratedRegex(@"^\s*// FEINT-(?<kind>EXPECT|SAFE): (?<attack>FA\d{3}) (?<method>[A-Z]+) (?<path>/\S*)\s*$")]
    private static partial Regex MarkerLine();

    /// <summary>One marked endpoint: a hole an attack must find, or a safe twin it must leave alone.</summary>
    public sealed record Marker(bool IsHole, string Attack, string Method, string Path) : IComparable<Marker>
    {
        public string Endpoint => $"{Method} {Path}";

        public int CompareTo(Marker? other) =>
            other is null ? 1 : string.CompareOrdinal($"{Attack} {Endpoint}", $"{other.Attack} {other.Endpoint}");
    }
}
