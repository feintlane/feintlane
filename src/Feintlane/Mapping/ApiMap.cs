namespace Feintlane.Mapping;

/// <summary>Everything a scan needs to know about an API, read from its OpenAPI document.</summary>
internal sealed record ApiMap
{
    public required string Title { get; init; }

    /// <summary>The OpenAPI version the document is written in: <c>2.0</c>, <c>3.0</c> or <c>3.1</c>.</summary>
    public required string SpecificationVersion { get; init; }

    /// <summary>
    /// The path the document's first server puts in front of every endpoint, such as <c>/api</c>; empty when there is none.
    /// </summary>
    public required string BasePath { get; init; }

    public required IReadOnlyList<ApiEndpoint> Endpoints { get; init; }

    /// <summary>What the reader noticed but could work around, as <c>pointer: message</c>.</summary>
    public required IReadOnlyList<string> Warnings { get; init; }

    /// <summary>
    /// The 1-based line of each path's entry under <c>paths</c> in the document, for reports that point at it. A path
    /// whose line is not known is missing.
    /// </summary>
    public IReadOnlyDictionary<string, int> PathLines { get; init; } = new Dictionary<string, int>();
}
