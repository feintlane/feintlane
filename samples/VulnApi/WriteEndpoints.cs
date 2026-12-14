namespace VulnApi;

/// <summary>
/// Endpoints that change data. A scan in safe mode sends them nothing, and says which attacks it could not run on them.
/// </summary>
internal static class WriteEndpoints
{
    public static void MapWriteEndpoints(this IEndpointRouteBuilder app)
    {
        // Takes the feedback and keeps nothing: it stands for every endpoint a scan must not call unless told to.
        app.MapPost("/feedback", () => Results.Accepted()).RequireBearerToken();
    }
}
