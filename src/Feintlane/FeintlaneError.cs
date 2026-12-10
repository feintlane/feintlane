namespace Feintlane;

/// <summary>
/// Why an operation failed: a code listed in <c>docs/errors.md</c>, and a message that says what went wrong and how to fix
/// it. A message never holds a secret, a header value or a response body.
/// </summary>
/// <param name="Code">
/// <c>FL</c> and four digits: <c>FL1xxx</c> for the engine, <c>FL6xxx</c> for the command line. Codes are never
/// renumbered, reused or removed, so a script may depend on them.
/// </param>
/// <param name="Message">What went wrong and how to fix it, in plain English. The wording may change between versions.</param>
public sealed record FeintlaneError(string Code, string Message)
{
    /// <summary>The code and the message, as one line.</summary>
    public override string ToString() => $"{Code}: {Message}";
}
