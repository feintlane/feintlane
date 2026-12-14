namespace Feintlane;

/// <summary>
/// The outcome of a scan: the findings it proved and what it took to prove them, or the errors that kept it from
/// starting, such as an OpenAPI document that cannot be read. <see cref="Succeeded"/> is true exactly when
/// <see cref="Errors"/> is empty.
/// </summary>
public sealed class ScanResult
{
    private static readonly IReadOnlyDictionary<string, int> NoLines = new Dictionary<string, int>();

    private ScanResult(IReadOnlyList<FeintlaneError> errors) => Errors = errors;

    /// <summary>Whether the scan ran. Findings, or none, are only meaningful when it did.</summary>
    public bool Succeeded => Errors.Count == 0;

    /// <summary>Why the scan did not run; empty when it did.</summary>
    public IReadOnlyList<FeintlaneError> Errors { get; }

    /// <summary>The OpenAPI document as given; a URL without its query, where tokens travel.</summary>
    public string Document { get; private init; } = string.Empty;

    /// <summary>The target's base URL.</summary>
    public string Target { get; private init; } = string.Empty;

    /// <summary>The API's title from its document.</summary>
    public string ApiTitle { get; private init; } = string.Empty;

    /// <summary>How many operations the document describes.</summary>
    public int EndpointCount { get; private init; }

    /// <summary>What the document reader could not use, such as an operation without responses.</summary>
    public IReadOnlyList<string> Warnings { get; private init; } = [];

    /// <summary>The proved holes, the most severe first.</summary>
    public IReadOnlyList<Finding> Findings { get; private init; } = [];

    /// <summary>
    /// The attacks that could not run on some endpoints, why, and what to do about it, by attack and reason. An endpoint
    /// listed here may hide a hole, whatever <see cref="Findings"/> says. Empty when the scan was cancelled: then any
    /// endpoint may not have been attacked (<see cref="Complete"/>).
    /// </summary>
    public IReadOnlyList<UntestedAttack> NotTested { get; private init; } = [];

    /// <summary>The requests the scan sent, and those it could not send or get an answer to.</summary>
    public ScanTraffic Traffic { get; private init; } = new();

    /// <summary>When the scan started.</summary>
    public DateTimeOffset StartedAt { get; private init; }

    /// <summary>How long the scan took.</summary>
    public TimeSpan Duration { get; private init; }

    /// <summary>
    /// False when the scan was cancelled: <see cref="Findings"/> then holds what was proved before it stopped, and an
    /// endpoint without a finding may still have a hole.
    /// </summary>
    public bool Complete { get; private init; }

    /// <summary>The line of each path's entry in the document, so a report can point at it; empty for a document it could not find them in.</summary>
    internal IReadOnlyDictionary<string, int> PathLines { get; private init; } = NoLines;

    internal static ScanResult Failure(IReadOnlyList<FeintlaneError> errors)
    {
        ArgumentNullException.ThrowIfNull(errors);
        ArgumentOutOfRangeException.ThrowIfZero(errors.Count);

        return new ScanResult(errors);
    }

    internal static ScanResult Success(
        string document,
        string target,
        Mapping.ApiMap map,
        IReadOnlyList<Finding> findings,
        IReadOnlyList<UntestedAttack> notTested,
        ScanTraffic traffic,
        DateTimeOffset startedAt,
        TimeSpan duration,
        bool complete) =>
        new([])
        {
            Document = document,
            Target = target,
            ApiTitle = map.Title,
            EndpointCount = map.Endpoints.Count,
            Warnings = map.Warnings,
            PathLines = map.PathLines,
            Findings = findings,
            NotTested = notTested,
            Traffic = traffic,
            StartedAt = startedAt,
            Duration = duration,
            Complete = complete
        };
}
