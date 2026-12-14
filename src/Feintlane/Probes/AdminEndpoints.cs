using System.IO.Enumeration;
using Feintlane.Mapping;

namespace Feintlane.Probes;

/// <summary>
/// Which endpoints only an admin may call: those with a path segment <c>admin</c>, and those matching a pattern the user
/// gave. Nothing in an OpenAPI document says so, and a guess would make findings nobody can trust.
/// </summary>
internal sealed class AdminEndpoints
{
    private const string AdminSegment = "admin";

    private readonly IReadOnlyList<string> patterns;

    private AdminEndpoints(IReadOnlyList<string> patterns) => this.patterns = patterns;

    /// <summary>Reads patterns such as <c>/reports/*</c>: a path as the document writes it, with <c>*</c> for anything.</summary>
    public static AdminEndpoints Create(IReadOnlyList<string> patterns)
    {
        ArgumentNullException.ThrowIfNull(patterns);

        // A pattern that is no path would match nothing, and the endpoints it was meant for would go untested.
        for (var index = 0; index < patterns.Count; index++)
        {
            if (string.IsNullOrWhiteSpace(patterns[index]) || patterns[index][0] is not ('/' or '*'))
                throw new FeintlaneException(ErrorCatalog.AdminOnlyInvalid(index + 1));
        }

        return new AdminEndpoints(patterns);
    }

    /// <summary>Why only an admin may call <paramref name="endpoint"/>, or <see langword="null"/> when nothing says so.</summary>
    public string? Reason(ApiEndpoint endpoint)
    {
        ArgumentNullException.ThrowIfNull(endpoint);

        if (patterns.FirstOrDefault(pattern => Matches(pattern, endpoint)) is { } given)
            return $"matches --admin-only '{given}'";

        return endpoint.Path.Split('/').Contains(AdminSegment, StringComparer.OrdinalIgnoreCase) ? $"has '{AdminSegment}' in its path" : null;
    }

    /// <summary>The first pattern no endpoint of the map matches, such as one with a typing mistake.</summary>
    public string? Unmatched(ApiMap map) =>
        patterns.FirstOrDefault(pattern => !map.Endpoints.Any(endpoint => Matches(pattern, endpoint)));

    private static bool Matches(string pattern, ApiEndpoint endpoint) =>
        FileSystemName.MatchesSimpleExpression(pattern, endpoint.Path, ignoreCase: true);
}
