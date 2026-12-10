using Microsoft.Extensions.Logging;

namespace Feintlane.Engine;

/// <summary>
/// What the engine logs. Paths are logged without their query, and identities by name: no message holds a credential,
/// a header value or a response body.
/// </summary>
internal static partial class EngineLog
{
    [LoggerMessage(EventId = 1001, Level = LogLevel.Debug, Message = "Sent {Method} {Path} as {Identity}; the API answered {Status} in {ElapsedMilliseconds} ms.")]
    public static partial void Answered(ILogger logger, string method, string path, string identity, int status, long elapsedMilliseconds);

    [LoggerMessage(EventId = 1002, Level = LogLevel.Warning, Message = "{Method} {Path} as {Identity} got no answer within {TimeoutSeconds} seconds.")]
    public static partial void TimedOut(ILogger logger, string method, string path, string identity, double timeoutSeconds);

    [LoggerMessage(EventId = 1003, Level = LogLevel.Warning, Message = "{Method} {Path} as {Identity} failed to connect: {Kind}.")]
    public static partial void Failed(ILogger logger, string method, string path, string identity, string kind);

    [LoggerMessage(EventId = 1004, Level = LogLevel.Information, Message = "The request budget of {Budget} is spent; no further requests are sent.")]
    public static partial void BudgetSpent(ILogger logger, int budget);

    [LoggerMessage(EventId = 1005, Level = LogLevel.Debug, Message = "{Method} {Path} was not sent: the scan runs in safe mode, which sends only methods that change nothing.")]
    public static partial void NotAllowed(ILogger logger, string method, string path);
}
