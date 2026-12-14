using System.IO.Enumeration;
using Feintlane.Mapping;

namespace Feintlane.Probes;

/// <summary>
/// Paths the user names on the command line, such as <c>/reports/*</c>: a path as the document writes it, with <c>*</c>
/// for anything, case ignored. The option they came with is kept, so an error can name it.
/// </summary>
internal sealed class PathPatterns
{
    private readonly IReadOnlyList<string> patterns;

    private PathPatterns(string option, IReadOnlyList<string> patterns)
    {
        Option = option;
        this.patterns = patterns;
    }

    /// <summary>The option the patterns were given with, such as <c>--shared</c>.</summary>
    public string Option { get; }

    public static PathPatterns Create(string option, IReadOnlyList<string> patterns)
    {
        ArgumentException.ThrowIfNullOrWhiteSpace(option);
        ArgumentNullException.ThrowIfNull(patterns);

        // A pattern that is no path would match nothing, and what it was meant for would happen without a word.
        for (var index = 0; index < patterns.Count; index++)
        {
            if (string.IsNullOrWhiteSpace(patterns[index]) || patterns[index][0] is not ('/' or '*'))
                throw new FeintlaneException(ErrorCatalog.PathPatternInvalid(option, index + 1));
        }

        return new PathPatterns(option, patterns);
    }

    /// <summary>The first pattern <paramref name="endpoint"/> matches, or <see langword="null"/>.</summary>
    public string? Match(ApiEndpoint endpoint)
    {
        ArgumentNullException.ThrowIfNull(endpoint);

        return patterns.FirstOrDefault(pattern => FileSystemName.MatchesSimpleExpression(pattern, endpoint.Path, ignoreCase: true));
    }

    /// <summary>The first pattern no endpoint of the map matches, such as one with a typing mistake.</summary>
    public string? Unmatched(ApiMap map) =>
        patterns.FirstOrDefault(pattern => !map.Endpoints.Any(endpoint => FileSystemName.MatchesSimpleExpression(pattern, endpoint.Path, ignoreCase: true)));
}
