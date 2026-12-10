using System.Collections.Frozen;
using System.Text.Json.Nodes;

namespace Feintlane.Mapping;

/// <summary>
/// The parts of a JSON schema that attacks and sample values need. <c>allOf</c> is merged in, and <c>oneOf</c> and
/// <c>anyOf</c> contribute their first choice, so every schema here is one concrete shape.
/// </summary>
internal sealed record ApiSchema
{
    public static ApiSchema Unknown { get; } = new();

    public SchemaType Type { get; init; }

    public bool Nullable { get; init; }

    public string? Format { get; init; }

    public IReadOnlyDictionary<string, ApiSchema> Properties { get; init; } = FrozenDictionary<string, ApiSchema>.Empty;

    public IReadOnlySet<string> Required { get; init; } = FrozenSet<string>.Empty;

    public ApiSchema? Items { get; init; }

    public IReadOnlyList<JsonNode?> Enum { get; init; } = [];

    public JsonNode? Example { get; init; }

    public JsonNode? Default { get; init; }

    public decimal? Minimum { get; init; }

    public bool ExclusiveMinimum { get; init; }

    public decimal? Maximum { get; init; }

    public bool ExclusiveMaximum { get; init; }

    public int? MinLength { get; init; }

    public int? MaxLength { get; init; }

    public int? MinItems { get; init; }

    public string? Pattern { get; init; }

    public bool ReadOnly { get; init; }

    public bool WriteOnly { get; init; }

    /// <summary>The schema refers back to itself, or nests too deep, and was cut here.</summary>
    public bool Truncated { get; init; }
}
