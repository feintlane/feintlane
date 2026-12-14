using Feintlane.Engine;

namespace Feintlane.Probes;

/// <summary>
/// Why an attack could not run on an endpoint, and what the user can do about it. The texts are fixed: nothing the target
/// sent and no credential ever goes into them. <see cref="Code"/> is public contract, like an attack id: never renamed or
/// reused.
/// </summary>
internal sealed record UntestedReason(string Code, string Why, string Fix)
{
    public static UntestedReason NeedsUser { get; } = new(
        "needs-user",
        "No signed-in user was given, and the attack acts as one.",
        "Give a test user's credentials with --auth or --identity.");

    public static UntestedReason NeedsSecondUser { get; } = new(
        "needs-second-user",
        "Only one signed-in user was given, and the attack compares what two users can read.",
        "Give a second test user with --identity, one who owns objects of their own.");

    public static UntestedReason NeedsAdmin { get; } = new(
        "needs-admin",
        "The endpoint is for admins, and no admin was given whose answer an ordinary user's could be compared with.",
        "Give an admin's credentials with --admin.");

    public static UntestedReason NeedsExpiredToken { get; } = new(
        "needs-expired-token",
        "No identity has a token that has expired, and Feintlane cannot make one without the API's signing key.",
        "Give a token of this API that has expired with --identity, such as expired=<token>.");

    public static UntestedReason NoList { get; } = new(
        "no-list",
        "The document has no list in front of the endpoint's ids (a GET of the path before each id), so nothing says whose object is whose.",
        "Describe the API's list endpoint in the OpenAPI document, if it has one.");

    public static UntestedReason NoOwnObject { get; } = new(
        "no-own-object",
        "No user's list showed an id that another user's list did not, so nothing says whose object is whose.",
        "Give test users who each own at least one object of this kind.");

    public static UntestedReason ParentEmpty { get; } = new(
        "parent-empty",
        "A list under a parent object of a user's own showed nothing to read.",
        "Give each test user at least one object under a parent of their own.");

    public static UntestedReason OwnerCannotRead { get; } = new(
        "owner-cannot-read",
        "A user could not read an object their own list showed them, so there was no owner's answer to compare with.",
        "Check that the test users' credentials are valid and that their objects can be read.");

    public static UntestedReason UserRefused { get; } = new(
        "user-refused",
        "The API refused a test user's own credentials here (401 or 403), so there was no accepted request to start from.",
        "Check that the user's credentials are valid; an endpoint only for another role, such as admins, is out of this attack's reach with an ordinary user's token.");

    public static UntestedReason AdminRefused { get; } = new(
        "admin-refused",
        "The API refused the admin's credentials here (401 or 403), so there was no admin's answer to compare with.",
        "Check that the credentials given with --admin are valid, have not expired and belong to an admin.");

    public static UntestedReason NothingToCompare { get; } = new(
        "nothing-to-compare",
        "The request the attack starts from did not succeed, or its answer was empty, so there was nothing to compare with.",
        "Give examples for the endpoint's parameters in the OpenAPI document, so that Feintlane's request reads something that exists.");

    public static UntestedReason Shared { get; } = new(
        "shared",
        "The endpoint was named with --shared: every signed-in user may read it.",
        "Leave it out of --shared if only its owner should read it.");

    public static UntestedReason SafeMode { get; } = new(
        "safe-mode",
        "A request the attack needed may change data, and the scan ran in safe mode.",
        "Run with --mode full against a test system to attack it.");

    public static UntestedReason OverBudget { get; } = new(
        "over-budget",
        "The request budget ran out before the attack sent a request it needed.",
        "Raise the budget with --budget.");

    public static UntestedReason TimedOut { get; } = new(
        "timed-out",
        "A request the attack needed got no answer within the timeout.",
        "Check that the API is healthy, or raise the timeout with --timeout.");

    public static UntestedReason Failed { get; } = new(
        "failed",
        "A request the attack needed failed before an answer, such as a refused or dropped connection.",
        "Check that the API is running and reachable from where Feintlane runs.");

    /// <summary>Why a request that was not answered, with <paramref name="outcome"/>, kept the attack from finishing.</summary>
    public static UntestedReason Unanswered(ExchangeOutcome outcome) => outcome switch
    {
        ExchangeOutcome.NotAllowedInSafeMode => SafeMode,
        ExchangeOutcome.BudgetExhausted => OverBudget,
        ExchangeOutcome.TimedOut => TimedOut,
        _ => Failed
    };
}
