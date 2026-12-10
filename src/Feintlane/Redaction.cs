namespace Feintlane;

/// <summary>Turns values that may carry a secret into a form that is safe to show in a message, a report or a log.</summary>
internal static class Redaction
{
    /// <summary>
    /// The URL without its user information, query or fragment, which are where tokens and keys travel in a URL.
    /// </summary>
    public static string Url(Uri url) =>
        url.IsAbsoluteUri ? url.GetComponents(UriComponents.SchemeAndServer | UriComponents.Path, UriFormat.UriEscaped) : "(relative URL)";
}
