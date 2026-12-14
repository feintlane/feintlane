using System.Security.Claims;

namespace VulnApi;

/// <summary>
/// API5, Broken Function Level Authorization. Every endpoint checks the token correctly; the holes forget to check that
/// its user is an admin. The safe ones are the ways a correct API can look like a broken one from outside.
/// </summary>
internal static class AdminEndpoints
{
    private static readonly object[] Invitations =
    [
        new { Id = 401, Email = "new.colleague@example.com" },
        new { Id = 402, Email = "another.colleague@example.com" }
    ];

    public static void MapAdminEndpoints(this IEndpointRouteBuilder app)
    {
        // Any signed-in user gets the list of users.
        // FEINT-EXPECT: FA501 GET /admin/users
        app.MapGet("/admin/users", () => new[] { SampleUsers.Alice, SampleUsers.Bob, SampleUsers.Support, SampleUsers.Admin })
            .RequireBearerToken();

        // FEINT-SAFE: FA501 GET /admin/invitations
        app.MapGet("/admin/invitations", () => Invitations).RequireBearerToken().RequireAdmin();

        // The list is checked, reading one by its id is not. Only an id from the admin's list shows it.
        // FEINT-EXPECT: FA501 GET /admin/invitations/{id}
        app.MapGet("/admin/invitations/{id}", (string id) => id switch
        {
            "401" => Results.Ok(Invitations[0]),
            "402" => Results.Ok(Invitations[1]),
            _ => Results.Problem(statusCode: StatusCodes.Status404NotFound)
        }).RequireBearerToken();

        // Filters instead of refusing: an ordinary user gets no alerts, and today there are none for the admin either.
        // FEINT-SAFE: FA501 GET /admin/alerts
        app.MapGet("/admin/alerts", () => new { Items = Array.Empty<string>(), Total = 0 }).RequireBearerToken();

        // Answers every user, each with their own name.
        // FEINT-SAFE: FA501 GET /admin/session
        app.MapGet("/admin/session", (ClaimsPrincipal user) => new { User = user.FindFirstValue(ClaimTypes.NameIdentifier) })
            .RequireBearerToken();

        // Public on purpose: the sign-in page asks for it before anyone has a token.
        // FEINT-SAFE: FA501 GET /admin/sign-in-options
        app.MapGet("/admin/sign-in-options", () => new { Password = true, Passkey = true });

        // Nothing in these paths says who they are for: a scan learns it from --admin-only "/operations/*".
        // FEINT-EXPECT: FA501 GET /operations/usage
        app.MapGet("/operations/usage", () => new { RequestsToday = 1204, Errors = 3 }).RequireBearerToken();

        // FEINT-SAFE: FA501 GET /operations/audit-log
        app.MapGet("/operations/audit-log", () => new[] { new { Action = "signed in", User = SampleUsers.Alice } })
            .RequireBearerToken().RequireAdmin();
    }
}
