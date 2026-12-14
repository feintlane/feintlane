using System.Text.Json.Nodes;
using Feintlane.Mapping;

namespace Feintlane.Probes;

/// <summary>
/// An endpoint that reads one object by its id, such as <c>GET /orders/{id}</c> or <c>GET /orders/{id}/invoice</c>, with
/// the endpoint that lists those objects, <c>GET /orders</c>.
/// </summary>
internal sealed record ItemEndpoint(ApiEndpoint Item, ApiEndpoint List, ApiParameter Id)
{
    /// <summary><paramref name="endpoint"/> as an item endpoint, or <see langword="null"/> when it is none or its list is not in the map.</summary>
    public static ItemEndpoint? Of(ApiMap map, ApiEndpoint endpoint)
    {
        if (endpoint.Method != "GET" || endpoint.Path.Count(character => character == '{') != 1)
            return null;

        var id = endpoint.Parameters.FirstOrDefault(parameter => parameter.Location == ApiParameterLocation.Path);
        if (id is null)
            return null;

        // The id must be a whole path segment, so that what is before it is the path of the list.
        var variable = $"/{{{id.Name}}}";
        var start = endpoint.Path.IndexOf(variable, StringComparison.Ordinal);
        var end = start + variable.Length;
        if (start <= 0 || (end < endpoint.Path.Length && endpoint.Path[end] != '/'))
            return null;

        var list = map.Endpoints.FirstOrDefault(other => other.Method == "GET" && other.Path == endpoint.Path[..start]);
        return list is null ? null : new ItemEndpoint(endpoint, list, id);
    }

    /// <summary>The request that reads the object with <paramref name="id"/>.</summary>
    public ApiRequest Read(string id) => SampleRequestBuilder.For(Item with
    {
        Parameters = [.. Item.Parameters.Select(parameter => parameter == Id ? parameter with { Example = JsonValue.Create(id) } : parameter)]
    });
}
