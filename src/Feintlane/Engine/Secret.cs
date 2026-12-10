namespace Feintlane.Engine;

/// <summary>
/// A value that must never be shown: a token, a password, an API key. It prints as <see cref="Mask"/>, so passing it to
/// a log, a message or a report by mistake shows nothing; only the engine reads it, when it sends a request.
/// </summary>
internal sealed class Secret(string value)
{
    public const string Mask = "****";

    public string Reveal() => value;

    public override string ToString() => Mask;
}
