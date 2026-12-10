using System.Diagnostics.CodeAnalysis;

namespace Feintlane.Mapping;

/// <summary>The map read from an OpenAPI document, or why it could not be read.</summary>
internal sealed class ApiMapResult
{
    private ApiMapResult(ApiMap? map, IReadOnlyList<FeintlaneError> errors)
    {
        Map = map;
        Errors = errors;
    }

    public ApiMap? Map { get; }

    public IReadOnlyList<FeintlaneError> Errors { get; }

    [MemberNotNullWhen(true, nameof(Map))]
    public bool Succeeded => Errors.Count == 0;

    public static ApiMapResult Success(ApiMap map) => new(map, []);

    public static ApiMapResult Failure(FeintlaneError error) => new(null, [error]);
}
