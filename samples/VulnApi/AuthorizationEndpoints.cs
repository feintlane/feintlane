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

        app.MapGet("/articles", Mine).RequireBearerToken();

        // Every signed-in user reads every article on purpose, though each user's list shows only the ones they wrote. From
        // outside it looks like a hole; a scan learns otherwise from --shared "/articles/*".
        // FEINT-SAFE: FA101 GET /articles/{id}
        app.MapGet("/articles/{id}", (string id) => Found(OwnedItems.Find(id))).RequireBearerToken();

        app.MapGet("/vouchers", Mine).RequireBearerToken();

        // The list still shows vouchers that were redeemed, and reading one answers 410 Gone, to its owner too: a scan has
        // no owner's answer to compare with, and says it could not test the endpoint.
        // FEINT-SAFE: FA101 GET /vouchers/{id}
        app.MapGet("/vouchers/{id}", (string id) => Results.Problem(statusCode: StatusCodes.Status410Gone)).RequireBearerToken();

        app.MapGet("/claims", Mine).RequireBearerToken();

        // Customers open each other's claims; the support team's own claims are closed to customers. Only a scan that
        // tries another pair of users after one with support finds it.
        // FEINT-EXPECT: FA101 GET /claims/{id}
        app.MapGet("/claims/{id}", (string id, ClaimsPrincipal user) =>
            Found(OwnedItems.Find(id) is { } item && (item.Owner != SampleUsers.Support || Subject(user) == SampleUsers.Support) ? item : null))
            .RequireBearerToken();

        app.MapGet("/stamps", Mine).RequireBearerToken();

        // Says only whether a stamp with the id exists, repeating the id: nobody's data, to anybody.
        // FEINT-SAFE: FA101 GET /stamps/{id}
        app.MapGet("/stamps/{id}", (string id) => new { Id = id, Valid = OwnedItems.Find(id) is not null }).RequireBearerToken();

        MapChangingAnswers(app);
    }

    private static void MapChangingAnswers(IEndpointRouteBuilder app)
    {
        app.MapGet("/statements", Mine).RequireBearerToken();

        // Any signed-in user opens any statement, and every answer carries a new trace id, so no two are equal byte for byte.
        // FEINT-EXPECT: FA101 GET /statements/{id}
        app.MapGet("/statements/{id}", (string id) => Traced(OwnedItems.Find(id))).RequireBearerToken();

        app.MapGet("/payslips", Mine).RequireBearerToken();

        // The same trace id in every answer, and the owner is checked.
        // FEINT-SAFE: FA101 GET /payslips/{id}
        app.MapGet("/payslips/{id}", (string id, ClaimsPrincipal user) =>
            Traced(OwnedItems.Find(id) is { } item && item.Owner == Subject(user) ? item : null)).RequireBearerToken();

        app.MapGet("/memos", Mine).RequireBearerToken();

        // Shows another user's memo with its text hidden: the answer differs from the owner's in its data, not only in the
        // trace id that changes on every read.
        // FEINT-SAFE: FA101 GET /memos/{id}
        app.MapGet("/memos/{id}", (string id, ClaimsPrincipal user) => OwnedItems.Find(id) is { } item
            ? Results.Ok(new { item.Id, item.Owner, Text = item.Owner == Subject(user) ? item.Text : "(hidden)", TraceId = TraceId() })
            : Results.Problem(statusCode: StatusCodes.Status404NotFound)).RequireBearerToken();

        app.MapGet("/dashboards", Mine).RequireBearerToken();

        // Answers every id with the caller's own dashboard and a new trace id: only the trace id may be left out of a
        // comparison, never whose dashboard it is.
        // FEINT-SAFE: FA101 GET /dashboards/{id}
        app.MapGet("/dashboards/{id}", (string id, ClaimsPrincipal user) =>
            new { User = Subject(user), Items = OwnedItems.Of(Subject(user)).Count(), TraceId = TraceId() }).RequireBearerToken();
    }

    private static IEnumerable<OwnedItem> Mine(ClaimsPrincipal user) => OwnedItems.Of(Subject(user));

    private static IResult Found(OwnedItem? item) =>
        item is null ? Results.Problem(statusCode: StatusCodes.Status404NotFound) : Results.Ok(item);

    private static IResult Traced(OwnedItem? item) =>
        item is null ? Results.Problem(statusCode: StatusCodes.Status404NotFound) : Results.Ok(new { item.Id, item.Owner, item.Text, TraceId = TraceId() });

    private static string TraceId() => Guid.NewGuid().ToString("N");

    private static string? Subject(ClaimsPrincipal user) => user.FindFirstValue(ClaimTypes.NameIdentifier);
}
