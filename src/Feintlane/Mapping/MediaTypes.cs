namespace Feintlane.Mapping;

/// <summary>Recognises the media types Feintlane can write a request body in.</summary>
internal static class MediaTypes
{
    public const string Json = "application/json";

    public const string Form = "application/x-www-form-urlencoded";

    /// <summary><c>application/json</c>, <c>application/problem+json</c>, <c>text/json</c> and their parameters.</summary>
    public static bool IsJson(string mediaType)
    {
        var essence = Essence(mediaType);
        return essence.EndsWith("/json", StringComparison.OrdinalIgnoreCase) || essence.EndsWith("+json", StringComparison.OrdinalIgnoreCase);
    }

    public static bool IsForm(string mediaType) => Essence(mediaType).Equals(Form, StringComparison.OrdinalIgnoreCase);

    public static bool IsText(string mediaType) => Essence(mediaType).StartsWith("text/", StringComparison.OrdinalIgnoreCase);

    private static ReadOnlySpan<char> Essence(string mediaType)
    {
        var separator = mediaType.IndexOf(';', StringComparison.Ordinal);
        return (separator < 0 ? mediaType : mediaType[..separator]).AsSpan().Trim();
    }
}
