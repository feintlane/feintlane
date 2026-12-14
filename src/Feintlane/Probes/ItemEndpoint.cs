using System.Text.Json.Nodes;
using System.Text.RegularExpressions;
using Feintlane.Mapping;

namespace Feintlane.Probes;

/// <summary>
/// An endpoint that reads one object by its id, such as <c>GET /orders/{id}</c> or <c>GET /orders/{id}/invoice</c>, with
/// the endpoint that lists those objects, <c>GET /orders</c>. A nested one, such as
/// <c>GET /projects/{projectId}/issues/{issueId}</c>, has a level for each id, each with its own list.
/// </summary>
internal sealed partial record ItemEndpoint(ApiEndpoint Item, IReadOnlyList<ItemLevel> Levels)
{
    /// <summary>The list of the objects the endpoint reads: the one in front of its last id.</summary>
    public ApiEndpoint List => Levels[^1].List;

    /// <summary>The last id in the path, the one that names the object.</summary>
    public ApiParameter Id => Levels[^1].Id;

    /// <summary>
    /// <paramref name="endpoint"/> as an item endpoint with at most <paramref name="maxLevels"/> ids, or
    /// <see langword="null"/> when it is none or a list in front of one of its ids is not in the map.
    /// </summary>
    public static ItemEndpoint? Of(ApiMap map, ApiEndpoint endpoint, int maxLevels = 1)
    {
        ArgumentNullException.ThrowIfNull(map);
        ArgumentNullException.ThrowIfNull(endpoint);

        if (endpoint.Method != "GET")
            return null;

        var segments = endpoint.Path.Split('/');
        var levels = new List<ItemLevel>();
        for (var index = 0; index < segments.Length; index++)
        {
            var segment = segments[index];
            if (!segment.Contains('{', StringComparison.Ordinal) && !segment.Contains('}', StringComparison.Ordinal))
                continue;

            // Each id must be a whole path segment, so that what is before it is the path of a list.
            if (!WholeVariable().IsMatch(segment))
                return null;

            var prefix = string.Join('/', segments[..index]);
            if (prefix.Length == 0 || levels.Count == maxLevels)
                return null;

            // Documents name a variable differently on different paths ({id} here, {projectId} there): the shape counts.
            var list = map.Endpoints.FirstOrDefault(other => other.Method == "GET" && Shape(other.Path) == Shape(prefix));
            if (list is null)
                return null;

            var name = segment[1..^1];
            var id = endpoint.Parameters.FirstOrDefault(parameter => parameter.Location == ApiParameterLocation.Path && parameter.Name == name)
                ?? new ApiParameter(name, ApiParameterLocation.Path, Required: true, ApiSchema.Unknown, Example: null);
            levels.Add(new ItemLevel(list, id));
        }

        return levels.Count > 0 ? new ItemEndpoint(endpoint, levels) : null;
    }

    /// <summary>The request that reads the object with <paramref name="ids"/>, one for each level, in path order.</summary>
    public ApiRequest Read(params IReadOnlyList<string> ids) => Fill(Item, ids);

    /// <summary>The request for the list of <paramref name="level"/>, under the objects that <paramref name="ids"/> name.</summary>
    public ApiRequest ListRequest(int level, IReadOnlyList<string> ids) => Fill(Levels[level].List, [.. ids.Take(level)]);

    private static ApiRequest Fill(ApiEndpoint endpoint, IReadOnlyList<string> ids)
    {
        var parameters = endpoint.Parameters.ToList();
        var names = WholeVariable().Matches(string.Join('\n', endpoint.Path.Split('/'))).Select(match => match.Value[1..^1]).ToList();
        for (var index = 0; index < names.Count && index < ids.Count; index++)
        {
            var value = JsonValue.Create(ids[index]);
            var position = parameters.FindIndex(parameter => parameter.Location == ApiParameterLocation.Path && parameter.Name == names[index]);
            if (position >= 0)
                parameters[position] = parameters[position] with { Example = value };
            else
                parameters.Add(new ApiParameter(names[index], ApiParameterLocation.Path, Required: true, ApiSchema.Unknown, value));
        }

        return SampleRequestBuilder.For(endpoint with { Parameters = parameters });
    }

    private static string Shape(string path) => AnyVariable().Replace(path, "{}");

    [GeneratedRegex(@"^\{[^{}/]+\}$", RegexOptions.Multiline)]
    private static partial Regex WholeVariable();

    [GeneratedRegex(@"\{[^{}/]+\}")]
    private static partial Regex AnyVariable();
}
