using System.Collections.Concurrent;
using Microsoft.Extensions.Logging;

namespace Feintlane.Tests.Engine;

/// <summary>Keeps every message logged to it, with the values of its placeholders, so a test can search them.</summary>
public sealed class CapturingLogger : ILogger
{
    public ConcurrentQueue<string> Messages { get; } = new();

    public IDisposable? BeginScope<TState>(TState state) where TState : notnull => null;

    public bool IsEnabled(LogLevel logLevel) => true;

    public void Log<TState>(LogLevel logLevel, EventId eventId, TState state, Exception? exception, Func<TState, Exception?, string> formatter)
    {
        var values = state is IEnumerable<KeyValuePair<string, object?>> pairs ? string.Join(" ", pairs.Select(pair => $"{pair.Key}={pair.Value}")) : string.Empty;
        Messages.Enqueue($"{formatter(state, exception)} | {values} | {exception}");
    }
}
