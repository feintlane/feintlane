namespace Feintlane;

/// <summary>
/// Thrown for a configuration mistake, such as a missing target or an identity without a credential, before the first
/// request is sent; or for a state Feintlane's own code should never reach. An expected outcome, such as a document
/// that cannot be read, is a failed result instead, never this exception.
/// </summary>
public sealed class FeintlaneException : Exception
{
    /// <summary>Creates the exception for <paramref name="error"/>; its message is the error's code and message.</summary>
    /// <param name="error">What went wrong, from Feintlane's error catalog.</param>
    public FeintlaneException(FeintlaneError error)
        : base((error ?? throw new ArgumentNullException(nameof(error))).ToString())
    {
        Error = error;
    }

    /// <summary>The code and message of what went wrong; the codes are listed in <c>docs/errors.md</c>.</summary>
    public FeintlaneError Error { get; }
}
