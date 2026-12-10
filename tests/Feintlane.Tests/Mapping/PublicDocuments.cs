using System.Text.Json;
using Feintlane.Mapping;

namespace Feintlane.Tests.Mapping;

/// <summary>The public documents in <c>Documents/</c>, and what a reader that misses nothing must find in them.</summary>
internal static class PublicDocuments
{
    public const string Swagger2 = "swagger-2.0-petstore-expanded.json";
    public const string OpenApi30 = "openapi-3.0-uspto.json";
    public const string OpenApi31 = "openapi-3.1-tictactoe.json";

    private static readonly string[] Methods = ["get", "put", "post", "delete", "options", "head", "patch", "trace"];
    private static readonly string[] IgnoredHeaders = ["accept", "content-type", "authorization"];

    public static string Path(string name) => RepositoryFiles.Path("tests", "Feintlane.Tests", "Mapping", "Documents", name);

    public static async Task<ApiMap> ReadAsync(string name)
    {
        using var document = new MemoryStream(await File.ReadAllBytesAsync(Path(name)));
        var result = await ApiDocumentReader.ReadAsync(document, name, CancellationToken.None);

        Assert.True(result.Succeeded, string.Join(Environment.NewLine, result.Errors));
        return result.Map;
    }

    /// <summary>
    /// Every operation in the document with the number of parameters it takes, counted straight from the JSON: path-level
    /// and operation-level parameters merged by name and location, references followed, ignored headers and Swagger 2.0
    /// body and form parameters (which become the request body) left out.
    /// </summary>
    public static Dictionary<string, int> Operations(string name)
    {
        using var document = JsonDocument.Parse(File.ReadAllBytes(Path(name)));
        var root = document.RootElement;
        var operations = new Dictionary<string, int>(StringComparer.Ordinal);

        foreach (var path in root.GetProperty("paths").EnumerateObject())
        {
            var shared = Parameters(root, path.Value);
            foreach (var operation in path.Value.EnumerateObject().Where(property => Methods.Contains(property.Name)))
            {
                var merged = shared.Union(Parameters(root, operation.Value)).ToHashSet();
                operations[$"{operation.Name.ToUpperInvariant()} {path.Name}"] = merged.Count;
            }
        }

        return operations;
    }

    private static HashSet<(string Name, string In)> Parameters(JsonElement root, JsonElement owner)
    {
        var parameters = new HashSet<(string, string)>();
        if (!owner.TryGetProperty("parameters", out var list))
            return parameters;

        foreach (var item in list.EnumerateArray())
        {
            var parameter = Resolve(root, item);
            var location = parameter.GetProperty("in").GetString()!;
            var name = parameter.GetProperty("name").GetString()!;
            if (location is "body" or "formData" || (location == "header" && IgnoredHeaders.Contains(name.ToLowerInvariant())))
                continue;

            parameters.Add((name, location));
        }

        return parameters;
    }

    private static JsonElement Resolve(JsonElement root, JsonElement item)
    {
        if (!item.TryGetProperty("$ref", out var reference))
            return item;

        var target = root;
        foreach (var segment in reference.GetString()!.TrimStart('#', '/').Split('/'))
            target = target.GetProperty(segment);

        return target;
    }
}
