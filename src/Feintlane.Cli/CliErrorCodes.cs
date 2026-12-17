namespace Feintlane.Cli;

/// <summary>The codes of the command's own errors: <c>FL6</c> and three digits. Never renumbered, reused or removed.</summary>
internal static class CliErrorCodes
{
    public const string ReportNotWritten = "FL6001";
    public const string ReportPathsClash = "FL6002";
    public const string ArgumentNotRecognized = "FL6003";
    public const string CredentialVariableMissing = "FL6004";
}
