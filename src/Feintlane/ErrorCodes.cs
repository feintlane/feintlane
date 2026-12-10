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
}
