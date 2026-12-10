using System.Text.Json.Nodes;

namespace Feintlane.Mapping;

/// <summary>The request body an endpoint takes, in the media type Feintlane will send: JSON when the endpoint accepts it.</summary>
internal sealed record ApiRequestBody(string MediaType, bool Required, ApiSchema Schema, JsonNode? Example);
