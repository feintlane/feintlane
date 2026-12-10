using Microsoft.Extensions.Logging;

namespace Feintlane;

/// <summary>
/// What to scan and how. Only <see cref="Document"/> and <see cref="Target"/> must be given; every other option has a
/// default that is right for most scans and safe for a small production API.
/// </summary>
public sealed record ScanOptions
{
    /// <summary>The request budget when <see cref="RequestBudget"/> is left out.</summary>
    public const int DefaultRequestBudget = Engine.HttpEngineOptions.DefaultRequestBudget;

    /// <summary>The requests in flight at once when <see cref="MaxConcurrency"/> is left out.</summary>
    public const int DefaultMaxConcurrency = Engine.HttpEngineOptions.DefaultMaxConcurrency;

    /// <summary>The timeout of one request when <see cref="RequestTimeout"/> is left out.</summary>
    public static readonly TimeSpan DefaultRequestTimeout = Engine.HttpEngineOptions.DefaultRequestTimeout;

    /// <summary>The API's OpenAPI document in JSON: a file path, or an <c>http</c> or <c>https</c> URL.</summary>
    public required string Document { get; init; }

    /// <summary>
    /// The API's base URL, such as <c>http://localhost:5080</c>. Every request goes there and nowhere else.
    /// </summary>
    public required string Target { get; init; }

    /// <summary>
    /// Confirms you own the target or are allowed in writing to test it. Needed only when the target is not this machine
    /// or a private network.
    /// </summary>
    public bool TargetOwnershipConfirmed { get; init; }

    /// <summary>
    /// The credential of the identity <c>default</c>, such as <c>Bearer &lt;token&gt;</c>. Leave it out to scan only as
    /// anonymous; give it for the attacks that need a signed-in user.
    /// </summary>
    public string? Auth { get; init; }

    /// <summary>
    /// More identities, each as <c>&lt;name&gt;=&lt;credential&gt;</c>, for attacks that need more than one user or an
    /// expired token.
    /// </summary>
    public IReadOnlyList<string> Identities { get; init; } = [];

    /// <summary>
    /// <see cref="SafetyMode.Safe"/> by default. <see cref="SafetyMode.Full"/> also sends methods that change or delete
    /// data: use it only on a copy of the API you can throw away.
    /// </summary>
    public SafetyMode Mode { get; init; } = SafetyMode.Safe;

    /// <summary>The most requests the scan sends; 1,000 by default. Raise it for a large API, lower it for a fragile one.</summary>
    public int RequestBudget { get; init; } = DefaultRequestBudget;

    /// <summary>The most requests in flight at once; 4 by default. Lower it for an API that limits connections.</summary>
    public int MaxConcurrency { get; init; } = DefaultMaxConcurrency;

    /// <summary>How long one request may take; 10 seconds by default. Raise it for a slow API.</summary>
    public TimeSpan RequestTimeout { get; init; } = DefaultRequestTimeout;

    /// <summary>Where the scan logs what it sends, without credentials. Nothing is logged when left out.</summary>
    public ILogger? Logger { get; init; }
}
