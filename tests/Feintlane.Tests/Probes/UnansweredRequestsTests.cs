using Feintlane.Engine;
using Feintlane.Mapping;
using Feintlane.Probes;

namespace Feintlane.Tests.Probes;

public sealed class UnansweredRequestsTests
{
    [Fact]
    public void Answered_requests_leave_an_attack_tested()
    {
        var unanswered = new UnansweredRequests();

        unanswered.Note(Exchange(ExchangeOutcome.Completed));

        Assert.Null(unanswered.Reason);
    }

    [Theory]
    [InlineData(nameof(ExchangeOutcome.NotAllowedInSafeMode), "safe-mode")]
    [InlineData(nameof(ExchangeOutcome.BudgetExhausted), "over-budget")]
    [InlineData(nameof(ExchangeOutcome.TimedOut), "timed-out")]
    [InlineData(nameof(ExchangeOutcome.Failed), "failed")]
    public void A_request_that_was_not_answered_names_why(string outcome, string reason)
    {
        var unanswered = new UnansweredRequests();

        unanswered.Note(Exchange(ExchangeOutcome.Completed));
        unanswered.Note(Exchange(Enum.Parse<ExchangeOutcome>(outcome)));
        unanswered.Note(Exchange(ExchangeOutcome.Completed));

        Assert.Equal(reason, unanswered.Reason?.Code);
    }

    [Fact]
    public void The_reason_does_not_depend_on_which_answer_came_first()
    {
        var timedOutFirst = new UnansweredRequests();
        timedOutFirst.Note(Exchange(ExchangeOutcome.TimedOut));
        timedOutFirst.Note(Exchange(ExchangeOutcome.BudgetExhausted));

        var budgetFirst = new UnansweredRequests();
        budgetFirst.Note(Exchange(ExchangeOutcome.BudgetExhausted));
        budgetFirst.Note(Exchange(ExchangeOutcome.TimedOut));

        Assert.Equal("over-budget", timedOutFirst.Reason?.Code);
        Assert.Equal("over-budget", budgetFirst.Reason?.Code);
    }

    private static HttpExchange Exchange(ExchangeOutcome outcome) => new()
    {
        Request = new ApiRequest("GET", "/orders", [], Body: null, MediaType: null),
        IdentityName = "anonymous",
        Url = new Uri("http://localhost/orders"),
        Outcome = outcome
    };
}
