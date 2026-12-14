namespace Feintlane;

/// <summary>The engine's error codes. Each has a row in <c>docs/errors.md</c>; none is ever renumbered or reused.</summary>
internal static class ErrorCodes
{
    public const string DocumentFileNotFound = "FL1001";
    public const string DocumentTooLarge = "FL1002";
    public const string DocumentNotJson = "FL1003";
    public const string DocumentUnreadable = "FL1004";
    public const string DocumentVersionUnsupported = "FL1005";
    public const string DocumentHasNoOperations = "FL1006";
    public const string DocumentDownloadFailed = "FL1007";
    public const string DocumentRedirected = "FL1008";
    public const string IdentityMalformed = "FL1009";
    public const string IdentityNameInvalid = "FL1010";
    public const string IdentityNameRepeated = "FL1011";
    public const string TargetInvalid = "FL1012";
    public const string TargetNotConfirmed = "FL1013";
    public const string RequestBudgetOutOfRange = "FL1014";
    public const string ConcurrencyOutOfRange = "FL1015";
    public const string RequestTimeoutOutOfRange = "FL1016";
    public const string HandlerFollowsRedirects = "FL1017";
    public const string RequestOutOfScope = "FL1018";
    public const string FindingWithoutAnswer = "FL1019";
    public const string DocumentDownloadTimedOut = "FL1020";
    public const string DocumentUnreachable = "FL1021";
    public const string TargetUnreachable = "FL1022";
    public const string AdminIsOrdinaryUser = "FL1023";
    public const string PathPatternInvalid = "FL1024";
    public const string AdminOnlyWithoutAdmin = "FL1025";
    public const string PathPatternMatchesNothing = "FL1026";
}
