using Feintlane.Engine;

namespace Feintlane.Probes;

/// <summary>Questions probes ask of an exchange.</summary>
internal static class Exchanges
{
    /// <summary>The API answered with a 2xx status: it did what was asked.</summary>
    public static bool Succeeded(this HttpExchange exchange) =>
        exchange.Outcome == ExchangeOutcome.Completed && exchange.StatusCode is >= 200 and < 300;

    /// <summary>The API refused for lack of valid credentials: 401 or 403.</summary>
    public static bool RefusedCredentials(this HttpExchange exchange) =>
        exchange.Outcome == ExchangeOutcome.Completed && exchange.StatusCode is 401 or 403;

    /// <summary>The value of a response header, or <see langword="null"/>.</summary>
    public static string? Header(this HttpExchange exchange, string name) =>
        exchange.ResponseHeaders.FirstOrDefault(header => header.Key.Equals(name, StringComparison.OrdinalIgnoreCase)).Value;

    public static string StatusText(this HttpExchange exchange) =>
        exchange.StatusCode?.ToString(System.Globalization.CultureInfo.InvariantCulture) ?? "no answer";
}
