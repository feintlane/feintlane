using System.Text;
using System.Text.Json;
using System.Text.Json.Nodes;
using System.Text.RegularExpressions;

namespace Feintlane.Mapping;

/// <summary>Builds the <see cref="ApiRequest"/> of an endpoint from its parameters and body.</summary>
internal static partial class SampleRequestBuilder
{
    // A path variable the document forgot to describe still needs a value; ids are the usual case.
    private const string UndescribedPathValue = "1";

    /// <summary>
    /// The endpoint's sample request. With <paramref name="everyValue"/>, every path, query and header parameter the
    /// sample sends gets that value instead of a valid one: the way to see how the API handles input it does not expect.
    /// </summary>
    public static ApiRequest For(ApiEndpoint endpoint, string? everyValue = null)
    {
        ArgumentNullException.ThrowIfNull(endpoint);

        var path = endpoint.Path;
        var query = new StringBuilder();
        var headers = new List<KeyValuePair<string, string>>();
        var cookies = new List<string>();

        foreach (var parameter in endpoint.Parameters)
        {
            if (!parameter.Required && parameter.Example is null && parameter.Location != ApiParameterLocation.Path)
                continue;

            var values = everyValue is not null && parameter.Location != ApiParameterLocation.Cookie
                ? [everyValue]
                : Values(SampleValues.For(parameter.Schema, parameter.Example));
            switch (parameter.Location)
            {
                case ApiParameterLocation.Path:
                    path = path.Replace($"{{{parameter.Name}}}", Uri.EscapeDataString(string.Join(',', values)), StringComparison.Ordinal);
                    break;
                case ApiParameterLocation.Query:
                    foreach (var value in values)
                        query.Append(query.Length == 0 ? '?' : '&').Append(Uri.EscapeDataString(parameter.Name)).Append('=').Append(Uri.EscapeDataString(value));
                    break;
                case ApiParameterLocation.Header:
                    headers.Add(new(parameter.Name, string.Join(',', values)));
                    break;
                case ApiParameterLocation.Cookie:
                    cookies.Add($"{parameter.Name}={Uri.EscapeDataString(string.Join(',', values))}");
                    break;
            }
        }

        if (cookies.Count > 0)
            headers.Add(new("Cookie", string.Join("; ", cookies)));

        path = PathVariable().Replace(path, UndescribedPathValue);
        return new ApiRequest(endpoint.Method, path + query, headers, Body(endpoint.Body), endpoint.Body?.MediaType);
    }

    private static string? Body(ApiRequestBody? body)
    {
        if (body is null)
            return null;

        var value = SampleValues.For(body.Schema, body.Example);
        if (MediaTypes.IsJson(body.MediaType))
            return value?.ToJsonString() ?? "null";

        if (MediaTypes.IsForm(body.MediaType))
        {
            var form = new StringBuilder();
            if (value is JsonObject fields)
            {
                foreach (var (name, field) in fields)
                {
                    foreach (var text in Values(field))
                        form.Append(form.Length == 0 ? "" : "&").Append(Uri.EscapeDataString(name)).Append('=').Append(Uri.EscapeDataString(text));
                }
            }

            return form.ToString();
        }

        return MediaTypes.IsText(body.MediaType) ? Values(value).FirstOrDefault() ?? string.Empty : null;
    }

    /// <summary>A value as it is written in a URL, a header or a form: an array gives one text per item.</summary>
    private static List<string> Values(JsonNode? node) => node switch
    {
        null => [string.Empty],
        JsonArray array => [.. array.Select(Text)],
        _ => [Text(node)]
    };

    private static string Text(JsonNode? node) => node switch
    {
        null => string.Empty,
        JsonValue value when value.GetValueKind() == JsonValueKind.String => value.GetValue<string>(),
        _ => node.ToJsonString()
    };

    [GeneratedRegex(@"\{[^{}/]+\}")]
    private static partial Regex PathVariable();
}
