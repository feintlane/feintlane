using Feintlane.Engine;

namespace Feintlane.Probes;

/// <summary>
/// Whether a request one attack on one endpoint needed went unanswered. An attack is only tested where every request it
/// waited for was answered: one that was not may have hidden the hole.
/// </summary>
internal sealed class UnansweredRequests
{
    // ExchangeOutcome.Completed (0) while every request was answered. Attacks wait for several requests at once, and the
    // lowest outcome is kept, so the reason does not depend on which answer came first.
    private int outcome;

    public UntestedReason? Reason => outcome == 0 ? null : UntestedReason.Unanswered((ExchangeOutcome)outcome);

    public void Note(HttpExchange exchange)
    {
        var noted = (int)exchange.Outcome;
        if (noted == (int)ExchangeOutcome.Completed)
            return;

        int seen;
        do
        {
            seen = Volatile.Read(ref outcome);
            if (seen != 0 && seen <= noted)
                return;
        }
        while (Interlocked.CompareExchange(ref outcome, noted, seen) != seen);
    }
}
