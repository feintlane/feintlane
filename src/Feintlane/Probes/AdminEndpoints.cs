using Feintlane.Mapping;

namespace Feintlane.Probes;

/// <summary>
/// Which endpoints only an admin may call: those with a path segment <c>admin</c>, and those matching a pattern the user
/// gave with <c>--admin-only</c>. Nothing in an OpenAPI document says so, and a guess would make findings nobody can trust.
/// </summary>
internal sealed class AdminEndpoints(PathPatterns patterns)
{
    public const string Option = "--admin-only";

    private const string AdminSegment = "admin";

    public PathPatterns Patterns { get; } = patterns;

    public static AdminEndpoints Create(IReadOnlyList<string> patterns) => new(PathPatterns.Create(Option, patterns));

    /// <summary>Why only an admin may call <paramref name="endpoint"/>, or <see langword="null"/> when nothing says so.</summary>
    public string? Reason(ApiEndpoint endpoint)
    {
        ArgumentNullException.ThrowIfNull(endpoint);

        if (Patterns.Match(endpoint) is { } given)
            return $"matches {Option} '{given}'";

        return endpoint.Path.Split('/').Contains(AdminSegment, StringComparer.OrdinalIgnoreCase) ? $"has '{AdminSegment}' in its path" : null;
    }
}
