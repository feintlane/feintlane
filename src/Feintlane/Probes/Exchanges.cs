using Feintlane.Engine;

namespace Feintlane.Probes;

/// <summary>Questions probes ask of an exchange.</summary>
internal static class Exchanges
{
    /// <summary>The API answered with a 2xx status: it did what was asked.</summary>
    public static bool Succeeded(this HttpExchange exchange) =>
        exchange.Outcome == ExchangeOutcome.Completed && exchange.StatusCode is >= 200 and < 300;

    /// <summary>The API did what was asked, and its answer was read to the end and holds something to compare.</summary>
    public static bool IsWhole(this HttpExchange exchange) =>
        exchange.Succeeded() && !exchange.ResponseTruncated && !exchange.ResponseBody.IsEmpty;

    /// <summary>Both answers are whole, with the same status and the same body to the byte.</summary>
    public static bool IsSameAs(this HttpExchange exchange, HttpExchange expected) =>
        exchange.IsWhole() && expected.IsWhole() && exchange.StatusCode == expected.StatusCode
        && exchange.ResponseBody.Span.SequenceEqual(expected.ResponseBody.Span);

    /// <summary>The API refused for lack of valid credentials: 401 or 403.</summary>
    public static bool RefusedCredentials(this HttpExchange exchange) =>
        exchange.Outcome == ExchangeOutcome.Completed && exchange.StatusCode is 401 or 403;

    /// <summary>The value of a response header, or <see langword="null"/>.</summary>
    public static string? Header(this HttpExchange exchange, string name) =>
        exchange.ResponseHeaders.FirstOrDefault(header => header.Key.Equals(name, StringComparison.OrdinalIgnoreCase)).Value;

    public static string StatusText(this HttpExchange exchange) =>
        exchange.StatusCode?.ToString(System.Globalization.CultureInfo.InvariantCulture) ?? "no answer";
}
