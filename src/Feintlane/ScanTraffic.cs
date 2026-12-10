namespace Feintlane;

/// <summary>
/// What a scan's traffic came to: how many requests it sent, and how many its attacks wanted but did not get an answer
/// to. A finding needs an answer, so a request that was not sent or not answered can hide a hole.
/// </summary>
public sealed record ScanTraffic
{
    /// <summary>The most requests the scan was allowed to send.</summary>
    public int RequestBudget { get; init; }

    /// <summary>Requests sent to the target, answered or not.</summary>
    public int Sent { get; init; }

    /// <summary>Sent requests that got no answer within the timeout.</summary>
    public int TimedOut { get; init; }

    /// <summary>Sent requests that failed before an answer, such as a refused or dropped connection.</summary>
    public int Failed { get; init; }

    /// <summary>Requests not sent because their method may change data and the scan ran in <see cref="SafetyMode.Safe"/>.</summary>
    public int NotSentInSafeMode { get; init; }

    /// <summary>Requests not sent because the budget was spent.</summary>
    public int NotSentOverBudget { get; init; }

    /// <summary>Whether the budget ran out before every attack had sent what it wanted.</summary>
    public bool BudgetExhausted => NotSentOverBudget > 0;
}
