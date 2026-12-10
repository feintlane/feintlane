namespace Feintlane.Tests.Samples;

/// <summary>
/// expected-findings.json is generated from the markers in the sample's code, like any generated file: the file in the
/// repository is compared with what the markers say now. Run the tests with FEINTLANE_WRITE_EXPECTED=1 to write it after
/// adding or changing a marker.
/// </summary>
public sealed class ExpectedFindingsTests(VulnApiHost api) : IClassFixture<VulnApiHost>
{
    [Fact]
    public void The_expected_findings_file_is_what_the_markers_say()
    {
        var generated = ExpectedFindings.Generate();
        var path = Path.Combine(ExpectedFindings.Folder, ExpectedFindings.FileName);

        if (Environment.GetEnvironmentVariable("FEINTLANE_WRITE_EXPECTED") == "1")
            File.WriteAllText(path, generated);

        Assert.True(File.Exists(path) && File.ReadAllText(path).ReplaceLineEndings("\n") == generated,
            $"{ExpectedFindings.FileName} is not what the markers say now. Run the tests with FEINTLANE_WRITE_EXPECTED=1 to write it.");
    }

    [Fact]
    public void Every_marker_names_an_endpoint_the_app_answers()
    {
        var endpoints = api.Endpoints();
        var paths = endpoints.Select(endpoint => endpoint[(endpoint.IndexOf(' ', StringComparison.Ordinal) + 1)..]).ToHashSet(StringComparer.Ordinal);

        // A safe twin may be safe because its route does not answer the method at all, such as TRACE on a GET-only
        // route; its path must still exist, or the twin proves nothing.
        var unknown = ExpectedFindings.Markers()
            .Where(marker => !endpoints.Contains(marker.Endpoint) && (marker.IsHole || !paths.Contains(marker.Path)))
            .Select(marker => marker.Endpoint);

        Assert.Empty(unknown);
    }

    [Fact]
    public void Every_hole_has_a_safe_twin()
    {
        var markers = ExpectedFindings.Markers();
        var withoutTwin = markers
            .Where(marker => marker.IsHole)
            .Select(marker => marker.Attack)
            .Except(markers.Where(marker => !marker.IsHole).Select(marker => marker.Attack));

        Assert.Empty(withoutTwin);
    }

    [Fact]
    public void Every_attack_id_is_led_by_the_digit_of_its_api_risk()
    {
        // CLAUDE.md, rule 2: FA1xx is API1, FA8xx is API8, FA0xx is outside the Top 10.
        foreach (var marker in ExpectedFindings.Markers())
        {
            var risk = marker.Attack[2] - '0';
            Assert.True(risk == 0 || Enum.IsDefined((ApiRisk)risk), $"{marker.Attack} does not start with the digit of an ApiRisk.");
        }
    }
}
