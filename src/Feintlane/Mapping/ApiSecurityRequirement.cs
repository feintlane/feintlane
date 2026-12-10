namespace Feintlane.Mapping;

/// <summary>
/// One way to be let in: every scheme listed, together. An empty list means the endpoint may also be called without
/// credentials.
/// </summary>
internal sealed record ApiSecurityRequirement(IReadOnlyList<ApiSecurityScheme> Schemes);
