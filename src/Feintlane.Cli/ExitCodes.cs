namespace Feintlane.Cli;

/// <summary>What the command's exit code tells a pipeline. Part of the public contract: never changed.</summary>
internal static class ExitCodes
{
    /// <summary>The scan ran, and found nothing at or above <c>--fail-on</c>.</summary>
    public const int Clean = 0;

    /// <summary>The scan ran, and found at least one hole at or above <c>--fail-on</c>.</summary>
    public const int Findings = 1;

    /// <summary>The scan could not run, or its report could not be written: a usage or configuration mistake, an unreadable document, a target that answered nothing.</summary>
    public const int Failed = 2;

    /// <summary>The scan was cancelled, such as with Ctrl+C; the reports hold what it proved before.</summary>
    public const int Cancelled = 130;
}
