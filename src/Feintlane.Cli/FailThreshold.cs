namespace Feintlane.Cli;

/// <summary>The least severe finding that makes the command exit with <see cref="ExitCodes.Findings"/>.</summary>
internal enum FailThreshold
{
    Info,
    Low,
    Medium,
    High,
    Critical,

    /// <summary>No finding fails the command: for a first look at an API, or a report collected for later.</summary>
    Never
}
