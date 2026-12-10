using System.Text.Json.Nodes;

namespace Feintlane.Mapping;

/// <summary>One parameter of an endpoint, with the example the document gives for it, if any.</summary>
internal sealed record ApiParameter(string Name, ApiParameterLocation Location, bool Required, ApiSchema Schema, JsonNode? Example);
