namespace Feintlane.Engine;

/// <summary>The number of requests a scan may still send. Safe to use from many requests at once.</summary>
internal sealed class RequestBudget(int total)
{
    private int remaining = total;

    public int Total { get; } = total;

    public int Used => Total - Math.Max(Volatile.Read(ref remaining), 0);

    /// <summary>Takes one request from the budget; <see langword="false"/> when it is spent.</summary>
    /// <summary>Whether a request was refused for lack of budget.</summary>
    public bool Exhausted => Volatile.Read(ref remaining) < 0;

    public bool TryTake() => Interlocked.Decrement(ref remaining) >= 0;
}
