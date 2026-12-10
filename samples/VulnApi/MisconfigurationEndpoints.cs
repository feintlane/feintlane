using System.Globalization;
using System.Text;

namespace VulnApi;

/// <summary>
/// API8:2023 Security Misconfiguration. Each hole sits next to a safe twin that does the same work, configured
/// correctly. Everything here is anonymous on purpose, so no authentication finding mixes in.
/// </summary>
internal static class MisconfigurationEndpoints
{
    public static void MapMisconfigurationEndpoints(this IEndpointRouteBuilder app)
    {
        // Any origin may read the response with the visitor's cookies.
        // FEINT-EXPECT: FA801 GET /partners/catalog
        app.MapGet("/partners/catalog", Catalog).RequireCors(CorsPolicies.AnyOrigin);

        // FEINT-SAFE: FA801 GET /catalog
        app.MapGet("/catalog", Catalog).RequireCors(CorsPolicies.AllowList);

        // FEINT-EXPECT: FA802 GET /exports/prices
        app.MapGet("/exports/prices", Prices).WithoutSecurityHeaders();

        // FEINT-SAFE: FA802 GET /prices
        app.MapGet("/prices", Prices);

        // A malformed id turns into an error page with the exception and its stack trace.
        // FEINT-EXPECT: FA803 GET /reports/{id}
        app.MapGet("/reports/{id}", (string id) =>
        {
            try
            {
                return Results.Ok(new { Id = int.Parse(id, CultureInfo.InvariantCulture), Status = "ready" });
            }
            catch (FormatException exception)
            {
                return Results.Text(exception.ToString(), statusCode: StatusCodes.Status500InternalServerError);
            }
        });

        // FEINT-SAFE: FA803 GET /receipts/{id}
        app.MapGet("/receipts/{id}", (string id) =>
            int.TryParse(id, CultureInfo.InvariantCulture, out var number)
                ? Results.Ok(new { Id = number, Status = "paid" })
                : Results.Problem(statusCode: StatusCodes.Status400BadRequest, title: "The id must be a number."));

        // TRACE echoes the request back, headers and cookies included (cross-site tracing).
        // FEINT-EXPECT: FA804 TRACE /diagnostics/echo
        app.MapGet("/diagnostics/echo", Healthy);
        app.MapMethods("/diagnostics/echo", [HttpMethods.Trace], Echo).ExcludeFromDescription();

        // FEINT-SAFE: FA804 TRACE /diagnostics/ping
        app.MapGet("/diagnostics/ping", Healthy);
    }

    private static object Catalog() => new[] { new { Sku = "TEA-01", Name = "Green tea" }, new { Sku = "TEA-02", Name = "Black tea" } };

    private static object Prices() => new[] { new { Sku = "TEA-01", Price = 4.50m }, new { Sku = "TEA-02", Price = 3.90m } };

    private static object Healthy() => new { Status = "ok" };

    private static IResult Echo(HttpRequest request)
    {
        var message = new StringBuilder()
            .Append(CultureInfo.InvariantCulture, $"{request.Method} {request.Path}{request.QueryString} {request.Protocol}\r\n");
        foreach (var (name, values) in request.Headers)
            message.Append(CultureInfo.InvariantCulture, $"{name}: {values}\r\n");

        return Results.Text(message.ToString(), "message/http");
    }
}
