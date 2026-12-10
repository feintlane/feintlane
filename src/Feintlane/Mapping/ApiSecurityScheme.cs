namespace Feintlane.Mapping;

/// <summary>
/// A security scheme the document defines. <paramref name="ParameterName"/> and <paramref name="Location"/> are set for an
/// API key: the header, query parameter or cookie it travels in.
/// </summary>
internal sealed record ApiSecurityScheme(string Name, SecuritySchemeKind Kind, string? ParameterName, ApiParameterLocation? Location);
