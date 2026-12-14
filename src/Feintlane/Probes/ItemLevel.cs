using Feintlane.Mapping;

namespace Feintlane.Probes;

/// <summary>One id in the path of an item endpoint, with the endpoint that lists the objects it names.</summary>
internal sealed record ItemLevel(ApiEndpoint List, ApiParameter Id);
