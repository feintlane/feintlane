using Feintlane.Mapping;

namespace Feintlane.Engine;

/// <summary>
/// One request and what came back. It never holds a credential: <see cref="Url"/> is the URL before an identity's
/// credential was added, and the identity is named, not copied.
/// </summary>
internal sealed record HttpExchange
{
    public required ApiRequest Request { get; init; }

    public required string IdentityName { get; init; }

    public required Uri Url { get; init; }

    public required ExchangeOutcome Outcome { get; init; }

    public int? StatusCode { get; init; }

    /// <summary>The response's headers and content headers, in the order they came.</summary>
    public IReadOnlyList<KeyValuePair<string, string>> ResponseHeaders { get; init; } = [];

    /// <summary>The start of the response body, up to <see cref="HttpEngineOptions.MaxResponseBytes"/>.</summary>
    public ReadOnlyMemory<byte> ResponseBody { get; init; }

    /// <summary>The body was longer than what was read.</summary>
    public bool ResponseTruncated { get; init; }

    public TimeSpan Elapsed { get; init; }

    /// <summary>
    /// For <see cref="ExchangeOutcome.Failed"/>, the kind of failure, such as <c>ConnectionError</c>. Never the exception's
    /// message, which can hold the URL or a proxy's password.
    /// </summary>
    public string? FailureKind { get; init; }
}
