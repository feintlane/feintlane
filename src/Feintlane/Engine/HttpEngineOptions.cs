namespace Feintlane.Engine;

/// <summary>
/// The limits of one scan's traffic. Every default is meant to be right for most users and safe for a small production
/// API; <see cref="Validate"/> refuses values outside the ranges before the first request.
/// </summary>
internal sealed record HttpEngineOptions
{
    public const int DefaultRequestBudget = 1000;
    public const int MinimumRequestBudget = 1;
    public const int MaximumRequestBudget = 100_000;

    public const int DefaultMaxConcurrency = 4;
    public const int MinimumMaxConcurrency = 1;
    public const int MaximumMaxConcurrency = 32;

    /// <summary>The most of a response body the engine reads; attacks look at the start of a body, not at all of it.</summary>
    public const int MaxResponseBytes = 1024 * 1024;

    public static readonly TimeSpan DefaultRequestTimeout = TimeSpan.FromSeconds(10);
    public static readonly TimeSpan MinimumRequestTimeout = TimeSpan.FromSeconds(1);
    public static readonly TimeSpan MaximumRequestTimeout = TimeSpan.FromMinutes(2);

    private static readonly HashSet<string> SafeMethods = new(["GET", "HEAD", "OPTIONS", "TRACE"], StringComparer.OrdinalIgnoreCase);

    /// <summary>The most requests one scan sends, whatever its attacks ask for.</summary>
    public int RequestBudget { get; init; } = DefaultRequestBudget;

    /// <summary>The most requests in flight at once.</summary>
    public int MaxConcurrency { get; init; } = DefaultMaxConcurrency;

    /// <summary>How long one request may take, from sending it to reading its body.</summary>
    public TimeSpan RequestTimeout { get; init; } = DefaultRequestTimeout;

    public SafetyMode Mode { get; init; } = SafetyMode.Safe;

    public bool Allows(string method) => Mode == SafetyMode.Full || SafeMethods.Contains(method);

    public void Validate()
    {
        if (RequestBudget is < MinimumRequestBudget or > MaximumRequestBudget)
            throw new FeintlaneException(ErrorCatalog.RequestBudgetOutOfRange(RequestBudget, MinimumRequestBudget, MaximumRequestBudget));

        if (MaxConcurrency is < MinimumMaxConcurrency or > MaximumMaxConcurrency)
            throw new FeintlaneException(ErrorCatalog.ConcurrencyOutOfRange(MaxConcurrency, MinimumMaxConcurrency, MaximumMaxConcurrency));

        if (RequestTimeout < MinimumRequestTimeout || RequestTimeout > MaximumRequestTimeout)
            throw new FeintlaneException(ErrorCatalog.RequestTimeoutOutOfRange(RequestTimeout, MinimumRequestTimeout, MaximumRequestTimeout));
    }
}
