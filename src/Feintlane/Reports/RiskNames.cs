using System.Globalization;

namespace Feintlane.Reports;

/// <summary>How reports name the OWASP API Security Top 10 (2023) categories.</summary>
internal static class RiskNames
{
    /// <summary>The category's id, such as <c>API2:2023</c>.</summary>
    public static string Id(ApiRisk risk) => string.Create(CultureInfo.InvariantCulture, $"API{(int)risk}:2023");

    /// <summary>Where a report links for an attack: its section of the attacks page.</summary>
    public static string HelpUri(string attackId) =>
        $"https://github.com/feintlane/feintlane/blob/main/docs/attacks.md#{attackId.ToLowerInvariant()}";
}
