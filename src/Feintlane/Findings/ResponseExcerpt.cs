using System.Text;
using Feintlane.Engine;

namespace Feintlane.Findings;

/// <summary>The part of a response a finding shows: its headers and the start of its body, with credentials masked.</summary>
internal static class ResponseExcerpt
{
    /// <summary>The most characters of a body a finding shows; the check has already read what it needed.</summary>
    public const int MaxCharacters = 2000;

    private const int SniffBytes = 512;

    public static IReadOnlyList<KeyValuePair<string, string>> Headers(HttpExchange exchange, SecretMasker masker) =>
        exchange.ResponseHeaders
            .Select(header => new KeyValuePair<string, string>(
                header.Key,
                header.Key.Equals("Set-Cookie", StringComparison.OrdinalIgnoreCase) ? MaskCookies(header.Value) : masker.Mask(header.Value)))
            .ToList();

    public static (string Text, bool Truncated) Body(HttpExchange exchange, SecretMasker masker)
    {
        var body = exchange.ResponseBody.Span;
        if (body.IsEmpty)
            return (string.Empty, exchange.ResponseTruncated);

        if (!LooksLikeText(exchange, body))
            return ($"({body.Length}{(exchange.ResponseTruncated ? "+" : "")} bytes of binary content, not shown)", exchange.ResponseTruncated);

        var text = Encoding.UTF8.GetString(body);
        var cut = text.Length > MaxCharacters;
        if (cut)
            text = text[..(char.IsHighSurrogate(text[MaxCharacters - 1]) ? MaxCharacters - 1 : MaxCharacters)];

        return (masker.Mask(text), cut || exchange.ResponseTruncated);
    }

    // A cookie the API sets is a session in the making: its name stays, its value never does.
    private static string MaskCookies(string value) =>
        string.Join(", ", value.Split(", ").Select(cookie =>
        {
            var separator = cookie.IndexOf('=', StringComparison.Ordinal);
            var attributes = cookie.IndexOf(';', StringComparison.Ordinal);
            return separator < 0 ? cookie : $"{cookie[..(separator + 1)]}{Secret.Mask}{(attributes < 0 ? "" : cookie[attributes..])}";
        }));

    private static bool LooksLikeText(HttpExchange exchange, ReadOnlySpan<byte> body)
    {
        var contentType = exchange.ResponseHeaders.FirstOrDefault(header => header.Key.Equals("Content-Type", StringComparison.OrdinalIgnoreCase)).Value;
        if (contentType is not null)
        {
            var essence = contentType.Split(';')[0].Trim();
            if (essence.StartsWith("text/", StringComparison.OrdinalIgnoreCase) || essence.Contains("json", StringComparison.OrdinalIgnoreCase)
                || essence.Contains("xml", StringComparison.OrdinalIgnoreCase) || essence.Equals("message/http", StringComparison.OrdinalIgnoreCase)
                || essence.Contains("javascript", StringComparison.OrdinalIgnoreCase) || essence.Contains("x-www-form-urlencoded", StringComparison.OrdinalIgnoreCase))
            {
                return true;
            }
        }

        return !body[..Math.Min(body.Length, SniffBytes)].Contains((byte)0);
    }
}
