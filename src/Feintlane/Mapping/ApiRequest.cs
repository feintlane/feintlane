namespace Feintlane.Mapping;

/// <summary>
/// A request to the API, before the engine adds an identity's credentials: a sample the document says the endpoint
/// accepts, or an attack's variation of one. <see cref="PathAndQuery"/> starts with <c>/</c> and is relative to the map's
/// base path. <see cref="Body"/> is <see langword="null"/> when the endpoint takes none, or takes
/// one in a media type Feintlane does not write yet; <see cref="MediaType"/> then still names it.
/// </summary>
internal sealed record ApiRequest(
    string Method,
    string PathAndQuery,
    IReadOnlyList<KeyValuePair<string, string>> Headers,
    string? Body,
    string? MediaType);
