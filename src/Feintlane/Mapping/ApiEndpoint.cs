namespace Feintlane.Mapping;

/// <summary>
/// One operation of the API: a method on a path template such as <c>/orders/{id}</c>, relative to the map's base path.
/// </summary>
internal sealed record ApiEndpoint
{
    public required string Method { get; init; }

    public required string Path { get; init; }

    public string? OperationId { get; init; }

    public required IReadOnlyList<ApiParameter> Parameters { get; init; }

    public ApiRequestBody? Body { get; init; }

    /// <summary>The ways to be let in, any one of which is enough. Empty when the document asks for no credentials.</summary>
    public required IReadOnlyList<ApiSecurityRequirement> Security { get; init; }

    /// <summary>The document says this endpoint needs credentials: no requirement may be met without one.</summary>
    public bool RequiresCredentials => Security.Count > 0 && Security.All(requirement => requirement.Schemes.Count > 0);

    /// <summary><c>GET /orders/{id}</c>.</summary>
    public override string ToString() => $"{Method} {Path}";
}
