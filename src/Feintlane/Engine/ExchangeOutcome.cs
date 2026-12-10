namespace Feintlane.Engine;

/// <summary>What happened to a request.</summary>
internal enum ExchangeOutcome
{
    /// <summary>The API answered; the exchange holds its status, headers and the start of its body.</summary>
    Completed,

    /// <summary>Not sent: the method may change data, and the scan runs in <see cref="SafetyMode.Safe"/>.</summary>
    NotAllowedInSafeMode,

    /// <summary>Not sent: the scan's request budget is spent.</summary>
    BudgetExhausted,

    /// <summary>Sent, but the API did not answer within the request timeout.</summary>
    TimedOut,

    /// <summary>Sent, but the connection failed; <see cref="HttpExchange.FailureKind"/> says how.</summary>
    Failed
}
