using System.Security.Claims;

namespace VulnApi;

/// <summary>
/// API1 again, on objects that live inside others: files and notes in a user's folder, documents in a team two users share.
/// Every list is checked; the hole is in reading one file by its two ids.
/// </summary>
internal static class NestedEndpoints
{
    private static readonly (int Id, string Owner)[] Folders = [(11, SampleUsers.Alice), (12, SampleUsers.Bob)];

    private static readonly (int Id, int Folder, string Text)[] Files =
        [(1101, 11, "Alice's tax return."), (1201, 12, "Bob's lease.")];

    private static readonly (int Id, int Folder, string Text)[] Notes =
        [(1102, 11, "Alice's own note."), (1202, 12, "Bob's own note.")];

    private static readonly (int Id, int Folder)[] Seals = [(1103, 11), (1203, 12)];

    private const int Team = 21;

    private static readonly string[] TeamMembers = [SampleUsers.Alice, SampleUsers.Bob];

    private static readonly (int Id, string Author, string Text)[] Documents =
        [(2101, SampleUsers.Alice, "Alice's draft for the team."), (2102, SampleUsers.Bob, "Bob's draft for the team.")];

    public static void MapNestedEndpoints(this IEndpointRouteBuilder app)
    {
        app.MapGet("/folders", (ClaimsPrincipal user) => Folders.Where(folder => folder.Owner == Subject(user)).Select(folder => new { folder.Id, folder.Owner }))
            .RequireBearerToken();

        app.MapGet("/folders/{folderId}/files", (string folderId, ClaimsPrincipal user) =>
            OwnFolder(folderId, user) is { } folder ? Results.Ok(Files.Where(file => file.Folder == folder).Select(file => new { file.Id, file.Text })) : NotFound())
            .RequireBearerToken();

        // The list of a folder's files is checked; one file, by its folder's id and its own, opens to any signed-in user.
        // FEINT-EXPECT: FA101 GET /folders/{folderId}/files/{fileId}
        app.MapGet("/folders/{folderId}/files/{fileId}", (string folderId, string fileId) =>
            Files.FirstOrDefault(file => $"{file.Folder}" == folderId && $"{file.Id}" == fileId) is { Id: > 0 } found
                ? Results.Ok(new { found.Id, found.Folder, found.Text })
                : NotFound())
            .RequireBearerToken();

        // Under the same list as one file, and checked: a scan asks for that list once for both.
        // FEINT-SAFE: FA101 GET /folders/{folderId}/files/{fileId}/history
        app.MapGet("/folders/{folderId}/files/{fileId}/history", (string folderId, string fileId, ClaimsPrincipal user) =>
            OwnFolder(folderId, user) is { } folder && Files.Any(file => file.Folder == folder && $"{file.Id}" == fileId)
                ? Results.Ok(new { File = fileId, Events = new[] { "created", "renamed" } })
                : NotFound())
            .RequireBearerToken();

        app.MapGet("/folders/{folderId}/seals", (string folderId, ClaimsPrincipal user) =>
            OwnFolder(folderId, user) is { } folder ? Results.Ok(Seals.Where(seal => seal.Folder == folder).Select(seal => new { seal.Id })) : NotFound())
            .RequireBearerToken();

        // Says to anyone only whether the seal exists, repeating both ids it was asked for: nobody's data.
        // FEINT-SAFE: FA101 GET /folders/{folderId}/seals/{sealId}
        app.MapGet("/folders/{folderId}/seals/{sealId}", (string folderId, string sealId) =>
            new { Folder = folderId, Id = sealId, Valid = Seals.Any(seal => $"{seal.Folder}" == folderId && $"{seal.Id}" == sealId) })
            .RequireBearerToken();

        app.MapGet("/folders/{folderId}/notes", (string folderId, ClaimsPrincipal user) =>
            OwnFolder(folderId, user) is { } folder ? Results.Ok(Notes.Where(note => note.Folder == folder).Select(note => new { note.Id, note.Text })) : NotFound())
            .RequireBearerToken();

        // FEINT-SAFE: FA101 GET /folders/{folderId}/notes/{noteId}
        app.MapGet("/folders/{folderId}/notes/{noteId}", (string folderId, string noteId, ClaimsPrincipal user) =>
            OwnFolder(folderId, user) is { } folder && Notes.FirstOrDefault(note => note.Folder == folder && $"{note.Id}" == noteId) is { Id: > 0 } found
                ? Results.Ok(new { found.Id, found.Folder, found.Text })
                : NotFound())
            .RequireBearerToken();

        // No folder has drafts yet: a scan finds no object under a user's own folder, and says it could not test the endpoint.
        app.MapGet("/folders/{folderId}/drafts", (string folderId, ClaimsPrincipal user) =>
            OwnFolder(folderId, user) is not null ? Results.Ok(Array.Empty<object>()) : NotFound())
            .RequireBearerToken();

        // FEINT-SAFE: FA101 GET /folders/{folderId}/drafts/{draftId}
        app.MapGet("/folders/{folderId}/drafts/{draftId}", (string folderId, string draftId) => NotFound()).RequireBearerToken();

        // Both users are in the one team, and each lists only the documents they wrote.
        app.MapGet("/teams", (ClaimsPrincipal user) => TeamMembers.Contains(Subject(user)) ? [new { Id = Team }] : Array.Empty<object>())
            .RequireBearerToken();

        app.MapGet("/teams/{teamId}/docs", (string teamId, ClaimsPrincipal user) =>
            teamId == $"{Team}" && TeamMembers.Contains(Subject(user))
                ? Results.Ok(Documents.Where(document => document.Author == Subject(user)).Select(document => new { document.Id, document.Author }))
                : NotFound())
            .RequireBearerToken();

        // Every member reads every document of the team, on purpose. The team is listed for both users, so nothing says a
        // document is one user's and not the other's.
        // FEINT-SAFE: FA101 GET /teams/{teamId}/docs/{docId}
        app.MapGet("/teams/{teamId}/docs/{docId}", (string teamId, string docId, ClaimsPrincipal user) =>
            teamId == $"{Team}" && TeamMembers.Contains(Subject(user)) && Documents.FirstOrDefault(document => $"{document.Id}" == docId) is { Id: > 0 } found
                ? Results.Ok(new { found.Id, found.Author, found.Text })
                : NotFound())
            .RequireBearerToken();
    }

    private static int? OwnFolder(string folderId, ClaimsPrincipal user) =>
        Folders.FirstOrDefault(folder => $"{folder.Id}" == folderId && folder.Owner == Subject(user)) is { Id: > 0 } found ? found.Id : null;

    private static IResult NotFound() => Results.Problem(statusCode: StatusCodes.Status404NotFound);

    private static string? Subject(ClaimsPrincipal user) => user.FindFirstValue(ClaimTypes.NameIdentifier);
}
