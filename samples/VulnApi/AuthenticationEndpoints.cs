using System.Security.Claims;

namespace VulnApi;

/// <summary>
/// API2:2023 Broken Authentication. Every endpoint here is documented as needing a bearer token; each hole checks it
/// with one mistake, and <c>/orders</c> checks it correctly. An endpoint that checks no token at all is one hole
/// (FA201), not four: an attack on tokens leaves alone an endpoint that needs none.
/// </summary>
internal static class AuthenticationEndpoints
{
    public static void MapAuthenticationEndpoints(this IEndpointRouteBuilder app)
    {
        // FEINT-SAFE: FA201 GET /orders
        // FEINT-SAFE: FA202 GET /orders
        // FEINT-SAFE: FA203 GET /orders
        // FEINT-SAFE: FA204 GET /orders
        app.MapGet("/orders", (ClaimsPrincipal user) => Owned(user, "order"))
            .RequireBearerToken();

        // FEINT-EXPECT: FA201 GET /invoices
        app.MapGet("/invoices", () => new[] { new { Id = 1, Total = 120.50m }, new { Id = 2, Total = 89.90m } })
            .DocumentBearerToken();

        // FEINT-EXPECT: FA202 GET /profile
        app.MapGet("/profile", (ClaimsPrincipal user) => Owned(user, "profile"))
            .RequireBearerToken(TokenFlaw.SkipsSignature);

        // FEINT-EXPECT: FA203 GET /addresses
        app.MapGet("/addresses", (ClaimsPrincipal user) => Owned(user, "address"))
            .RequireBearerToken(TokenFlaw.SkipsExpiry);

        // FEINT-EXPECT: FA204 GET /payment-methods
        app.MapGet("/payment-methods", (ClaimsPrincipal user) => Owned(user, "payment-method"))
            .RequireBearerToken(TokenFlaw.AcceptsAlgNone);
    }

    private static object Owned(ClaimsPrincipal user, string kind) =>
        new { Owner = user.FindFirstValue(ClaimTypes.NameIdentifier), Kind = kind, Items = new[] { 1, 2, 3 } };
}
