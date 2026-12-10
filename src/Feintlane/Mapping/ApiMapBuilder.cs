using Microsoft.OpenApi;
using Microsoft.OpenApi.Reader;

namespace Feintlane.Mapping;

/// <summary>Builds the <see cref="ApiMap"/> of one OpenAPI document that Microsoft.OpenApi has read.</summary>
internal sealed class ApiMapBuilder
{
    // OpenAPI says these header parameters are ignored: they are set by the media types and the security schemes.
    private static readonly HashSet<string> IgnoredHeaders = new(["Accept", "Content-Type", "Authorization"], StringComparer.OrdinalIgnoreCase);

    private readonly SchemaConverter schemas = new();

    public ApiMap Build(OpenApiDocument document, OpenApiDiagnostic diagnostic)
    {
        var endpoints = new List<ApiEndpoint>();
        foreach (var (path, item) in document.Paths ?? [])
        {
            foreach (var (method, operation) in item.Operations ?? [])
            {
                endpoints.Add(new ApiEndpoint
                {
                    Method = method.Method.ToUpperInvariant(),
                    Path = path,
                    OperationId = operation.OperationId,
                    Parameters = Parameters(item.Parameters, operation.Parameters),
                    Body = Body(operation.RequestBody),
                    Security = Security(operation.Security ?? document.Security)
                });
            }
        }

        return new ApiMap
        {
            Title = document.Info?.Title ?? string.Empty,
            SpecificationVersion = diagnostic.SpecificationVersion switch
            {
                OpenApiSpecVersion.OpenApi2_0 => "2.0",
                OpenApiSpecVersion.OpenApi3_0 => "3.0",
                _ => "3.1"
            },
            BasePath = BasePath(document.Servers?.FirstOrDefault()),
            Endpoints = endpoints,
            Warnings = diagnostic.Warnings.Concat(diagnostic.Errors).Select(error => $"{error.Pointer}: {error.Message}").ToList()
        };
    }

    private List<ApiParameter> Parameters(IList<IOpenApiParameter>? shared, IList<IOpenApiParameter>? own)
    {
        // An operation's parameter replaces the path's parameter with the same name and location.
        var parameters = new Dictionary<(string, ApiParameterLocation), ApiParameter>();
        foreach (var parameter in (shared ?? []).Concat(own ?? []))
        {
            if (Parameter(parameter) is { } converted)
                parameters[(converted.Name, converted.Location)] = converted;
        }

        return [.. parameters.Values];
    }

    private ApiParameter? Parameter(IOpenApiParameter parameter)
    {
        ApiParameterLocation? location = parameter.In switch
        {
            ParameterLocation.Path => ApiParameterLocation.Path,
            ParameterLocation.Query => ApiParameterLocation.Query,
            ParameterLocation.Header => ApiParameterLocation.Header,
            ParameterLocation.Cookie => ApiParameterLocation.Cookie,
            _ => null
        };

        if (parameter.Name is not { Length: > 0 } name || location is null
            || (location == ApiParameterLocation.Header && IgnoredHeaders.Contains(name)))
        {
            return null;
        }

        var schema = parameter.Schema ?? parameter.Content?.Values.FirstOrDefault()?.Schema;
        var example = parameter.Example ?? parameter.Examples?.Values.FirstOrDefault()?.Value;

        // A path parameter is always required, whatever the document says.
        return new ApiParameter(name, location.Value, parameter.Required || location == ApiParameterLocation.Path, schemas.Convert(schema), example?.DeepClone());
    }

    private ApiRequestBody? Body(IOpenApiRequestBody? body)
    {
        if (body?.Content is not { Count: > 0 } content)
            return null;

        var mediaType = content.Keys.FirstOrDefault(MediaTypes.IsJson)
            ?? content.Keys.FirstOrDefault(MediaTypes.IsForm)
            ?? content.Keys.First();
        var media = content[mediaType];

        return new ApiRequestBody(
            mediaType,
            body.Required,
            schemas.Convert(media.Schema),
            (media.Example ?? media.Examples?.Values.FirstOrDefault()?.Value)?.DeepClone());
    }

    private static List<ApiSecurityRequirement> Security(IList<OpenApiSecurityRequirement>? requirements) =>
        requirements?.Select(requirement => new ApiSecurityRequirement(requirement.Keys.Select(Scheme).ToList())).ToList() ?? [];

    private static ApiSecurityScheme Scheme(OpenApiSecuritySchemeReference scheme)
    {
        var name = scheme.Reference?.Id ?? string.Empty;
        if (scheme.Target is null)
            return new ApiSecurityScheme(name, SecuritySchemeKind.Unknown, null, null);

        var kind = scheme.Type switch
        {
            SecuritySchemeType.Http when string.Equals(scheme.Scheme, "bearer", StringComparison.OrdinalIgnoreCase) => SecuritySchemeKind.Bearer,
            SecuritySchemeType.Http when string.Equals(scheme.Scheme, "basic", StringComparison.OrdinalIgnoreCase) => SecuritySchemeKind.Basic,
            SecuritySchemeType.Http => SecuritySchemeKind.OtherHttp,
            SecuritySchemeType.ApiKey => SecuritySchemeKind.ApiKey,
            SecuritySchemeType.OAuth2 => SecuritySchemeKind.OAuth2,
            SecuritySchemeType.OpenIdConnect => SecuritySchemeKind.OpenIdConnect,
            SecuritySchemeType.MutualTLS => SecuritySchemeKind.MutualTls,
            _ => SecuritySchemeKind.Unknown
        };

        ApiParameterLocation? location = kind != SecuritySchemeKind.ApiKey ? null : scheme.In switch
        {
            ParameterLocation.Query => ApiParameterLocation.Query,
            ParameterLocation.Cookie => ApiParameterLocation.Cookie,
            _ => ApiParameterLocation.Header
        };

        return new ApiSecurityScheme(name, kind, kind == SecuritySchemeKind.ApiKey ? scheme.Name : null, location);
    }

    private static string BasePath(OpenApiServer? server)
    {
        if (server?.Url is not { Length: > 0 } url)
            return string.Empty;

        // A server URL may hold variables, such as {scheme}://api.example.com/{version}; each has a default.
        foreach (var (name, variable) in server.Variables ?? new Dictionary<string, OpenApiServerVariable>())
            url = url.Replace($"{{{name}}}", variable.Default ?? string.Empty, StringComparison.Ordinal);

        var path = Uri.TryCreate(url, UriKind.Absolute, out var absolute) && absolute.Scheme is "http" or "https"
            ? absolute.AbsolutePath
            : url;

        return path.TrimEnd('/');
    }
}
