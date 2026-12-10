using System.Security.Claims;

namespace VulnApi;

/// <summary>Lets a request through only with a bearer token that the check, with its <paramref name="flaw"/>, accepts.</summary>
internal sealed class BearerTokenFilter(TokenFlaw flaw) : IEndpointFilter
{
    private const string Scheme = "Bearer ";

    public async ValueTask<object?> InvokeAsync(EndpointFilterInvocationContext context, EndpointFilterDelegate next)
    {
        var http = context.HttpContext;
        var authorization = http.Request.Headers.Authorization.ToString();

        if (!authorization.StartsWith(Scheme, StringComparison.OrdinalIgnoreCase)
            || http.RequestServices.GetRequiredService<BearerTokens>().Subject(authorization[Scheme.Length..].Trim(), flaw) is not { } subject)
        {
            return Results.Unauthorized();
        }

        http.User = new ClaimsPrincipal(new ClaimsIdentity([new Claim(ClaimTypes.NameIdentifier, subject)], "Bearer"));
        return await next(context);
    }
}
