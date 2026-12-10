namespace Feintlane.Mapping;

/// <summary>Where a parameter travels in a request.</summary>
internal enum ApiParameterLocation
{
    Path,
    Query,
    Header,
    Cookie
}
