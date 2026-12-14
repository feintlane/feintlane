using System.Security.Claims;

namespace VulnApi;

/// <summary>How an endpoint is protected, and what its OpenAPI document claims.</summary>
internal static class EndpointConventions
{
    /// <summary>Documents a bearer token and checks it, making the given <paramref name="flaw"/>.</summary>
    public static RouteHandlerBuilder RequireBearerToken(this RouteHandlerBuilder endpoint, TokenFlaw flaw = TokenFlaw.None) =>
        endpoint.DocumentBearerToken().AddEndpointFilter(new BearerTokenFilter(flaw));

    /// <summary>Refuses every user but the admin with 403. Goes after <see cref="RequireBearerToken"/>, which finds out who it is.</summary>
    public static RouteHandlerBuilder RequireAdmin(this RouteHandlerBuilder endpoint) =>
        endpoint.AddEndpointFilter(async (context, next) =>
            context.HttpContext.User.FindFirstValue(ClaimTypes.NameIdentifier) == SampleUsers.Admin
                ? await next(context)
                : Results.Problem(statusCode: StatusCodes.Status403Forbidden));

    /// <summary>Documents a bearer token without checking one: the document promises what the code does not do.</summary>
    public static RouteHandlerBuilder DocumentBearerToken(this RouteHandlerBuilder endpoint) =>
        endpoint.WithMetadata(new BearerTokenRequired());

    /// <summary>Leaves out the hardening headers every other response carries.</summary>
    public static RouteHandlerBuilder WithoutSecurityHeaders(this RouteHandlerBuilder endpoint) =>
        endpoint.WithMetadata(new NoSecurityHeaders());
}
