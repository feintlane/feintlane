namespace Feintlane.Mapping;

/// <summary>
/// A request that the document says the endpoint accepts, before any credentials are added. <see cref="PathAndQuery"/> is
/// relative to the map's base path. <see cref="Body"/> is <see langword="null"/> when the endpoint takes none, or takes
/// one in a media type Feintlane does not write yet; <see cref="MediaType"/> then still names it.
/// </summary>
internal sealed record SampleRequest(
    string Method,
    string PathAndQuery,
    IReadOnlyList<KeyValuePair<string, string>> Headers,
    string? Body,
    string? MediaType);
