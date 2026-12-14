using System.Security.Claims;

namespace VulnApi;

/// <summary>
/// API1, Broken Object Level Authorization. Every endpoint checks the token correctly; they differ in whose objects it
/// opens. The safe ones are the ways a correct API can look like a broken one from outside.
/// </summary>
internal static class AuthorizationEndpoints
{
    public static void MapAuthorizationEndpoints(this IEndpointRouteBuilder app)
    {
        app.MapGet("/letters", Mine).RequireBearerToken();

        // The list shows only the caller's letters, but any signed-in user opens any letter by its id.
        // FEINT-EXPECT: FA101 GET /letters/{id}
        app.MapGet("/letters/{id}", (string id) => Found(OwnedItems.Find(id))).RequireBearerToken();

        app.MapGet("/parcels", Mine).RequireBearerToken();

        // FEINT-SAFE: FA101 GET /parcels/{id}
        app.MapGet("/parcels/{id}", (string id, ClaimsPrincipal user) =>
            Found(OwnedItems.Find(id) is { } item && item.Owner == Subject(user) ? item : null)).RequireBearerToken();

        // Shared on purpose: the list itself shows everyone's recipes to everyone.
        app.MapGet("/recipes", () => OwnedItems.Everyones).RequireBearerToken();

        // FEINT-SAFE: FA101 GET /recipes/{id}
        app.MapGet("/recipes/{id}", (string id) => Found(OwnedItems.Find(id))).RequireBearerToken();

        app.MapGet("/wish-lists", Mine).RequireBearerToken();

        // Public on purpose, like a link to share: no token is asked for.
        // FEINT-SAFE: FA101 GET /wish-lists/{id}
        app.MapGet("/wish-lists/{id}", (string id) => Found(OwnedItems.Find(id)));

        app.MapGet("/badges", Mine).RequireBearerToken();

        // Answers every id, but always with the caller's own badge.
        // FEINT-SAFE: FA101 GET /badges/{id}
        app.MapGet("/badges/{id}", (string id, ClaimsPrincipal user) => Found(OwnedItems.Of(Subject(user)).FirstOrDefault()))
            .RequireBearerToken();

        app.MapGet("/surveys", Mine).RequireBearerToken();

        // Answers every id with the same blank form, which belongs to nobody.
        // FEINT-SAFE: FA101 GET /surveys/{id}
        app.MapGet("/surveys/{id}", (string id) => new { Title = "How did we do?", Questions = 3 }).RequireBearerToken();

        app.MapGet("/tickets", Mine).RequireBearerToken();

        // Support may open every customer's ticket; a customer only their own.
        // FEINT-SAFE: FA101 GET /tickets/{id}
        app.MapGet("/tickets/{id}", (string id, ClaimsPrincipal user) =>
            Found(OwnedItems.Find(id) is { } item && (item.Owner == Subject(user) || Subject(user) == SampleUsers.Support) ? item : null))
            .RequireBearerToken();
    }

    private static IEnumerable<OwnedItem> Mine(ClaimsPrincipal user) => OwnedItems.Of(Subject(user));

    private static IResult Found(OwnedItem? item) =>
        item is null ? Results.Problem(statusCode: StatusCodes.Status404NotFound) : Results.Ok(item);

    private static string? Subject(ClaimsPrincipal user) => user.FindFirstValue(ClaimTypes.NameIdentifier);
}
