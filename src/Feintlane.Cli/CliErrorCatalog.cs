using System.Globalization;

namespace Feintlane.Cli;

/// <summary>Every message of the command's own errors, each saying what went wrong and how to fix it.</summary>
internal static class CliErrorCatalog
{
    public static FeintlaneError ReportNotWritten(string option, string path, string kind) => new(
        CliErrorCodes.ReportNotWritten,
        $"The report given with {option} could not be written to '{path}' ({kind}). Check that its folder exists and that you may write there.");

    public static FeintlaneError ReportPathsClash(string path) => new(
        CliErrorCodes.ReportPathsClash,
        $"--json and --sarif both name '{path}', so one report would overwrite the other. Give each report a file of its own.");

    public static FeintlaneError ArgumentNotRecognized(int position) => new(
        CliErrorCodes.ArgumentNotRecognized,
        string.Create(CultureInfo.InvariantCulture,
            $"Argument {position} on the command line is not an option or value feintlane knows, so nothing was scanned. It is not shown, in case it is part of a credential: a credential with a space, such as Bearer <token>, must be in quotes, as in --auth \"Bearer <token>\"."));

    public static FeintlaneError CredentialVariableMissing(string identity) => new(
        CliErrorCodes.CredentialVariableMissing,
        $"{identity} is a name without a credential, and the environment variable that goes with the name is missing or empty, so nothing was scanned. "
        + "The name is not shown, in case it is part of a credential. Set the variable, FEINTLANE_ and the name in capitals with '_' for '-' (bob reads FEINTLANE_BOB), or give <name>=<credential>.");
}
