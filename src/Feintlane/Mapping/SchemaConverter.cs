using System.Collections.Frozen;
using System.Globalization;
using System.Text.Json.Nodes;
using Microsoft.OpenApi;

namespace Feintlane.Mapping;

/// <summary>
/// Turns the schemas of one document into <see cref="ApiSchema"/>. A schema that refers back to itself is cut where the
/// loop closes, and inline nesting stops at <see cref="MaxDepth"/>, so a hostile document cannot make this run forever.
/// A referenced schema is converted once and shared.
/// </summary>
internal sealed class SchemaConverter
{
    public const int MaxDepth = 32;

    private readonly Dictionary<string, ApiSchema> converted = new(StringComparer.Ordinal);
    private readonly HashSet<string> inProgress = new(StringComparer.Ordinal);

    public ApiSchema Convert(IOpenApiSchema? schema) => Convert(schema, depth: 0);

    private ApiSchema Convert(IOpenApiSchema? schema, int depth)
    {
        if (schema is null)
            return ApiSchema.Unknown;

        if (depth > MaxDepth)
            return ApiSchema.Unknown with { Truncated = true };

        if (schema is not OpenApiSchemaReference { Reference.Id: { } id })
            return Build(schema, depth);

        if (converted.TryGetValue(id, out var done))
            return done;

        if (!inProgress.Add(id))
            return ApiSchema.Unknown with { Type = TypeOf(schema), Truncated = true };

        try
        {
            var result = Build(schema, depth);
            converted[id] = result;
            return result;
        }
        finally
        {
            inProgress.Remove(id);
        }
    }

    private ApiSchema Build(IOpenApiSchema schema, int depth)
    {
        var own = new ApiSchema
        {
            Type = TypeOf(schema),
            Nullable = schema.Type?.HasFlag(JsonSchemaType.Null) == true,
            Format = schema.Format,
            Properties = Properties(schema, depth),
            Required = schema.Required?.ToFrozenSet(StringComparer.Ordinal) ?? FrozenSet<string>.Empty,
            Items = schema.Items is null ? null : Convert(schema.Items, depth + 1),
            Enum = schema.Enum?.Select(value => value?.DeepClone()).ToList() ?? [],
            Example = Example(schema),
            Default = schema.Default?.DeepClone(),
            Minimum = Number(schema.Minimum) ?? Number(schema.ExclusiveMinimum),
            ExclusiveMinimum = Number(schema.Minimum) is null && Number(schema.ExclusiveMinimum) is not null,
            Maximum = Number(schema.Maximum) ?? Number(schema.ExclusiveMaximum),
            ExclusiveMaximum = Number(schema.Maximum) is null && Number(schema.ExclusiveMaximum) is not null,
            MinLength = schema.MinLength,
            MaxLength = schema.MaxLength,
            MinItems = schema.MinItems,
            Pattern = schema.Pattern,
            ReadOnly = schema.ReadOnly,
            WriteOnly = schema.WriteOnly
        };

        // allOf is every part at once; oneOf and anyOf are choices, and the first one stands for them all.
        var parts = (schema.AllOf ?? []).AsEnumerable();
        if ((schema.OneOf?.FirstOrDefault() ?? schema.AnyOf?.FirstOrDefault()) is { } choice)
            parts = parts.Append(choice);

        var merged = parts.Aggregate(own, (whole, part) => Merge(whole, Convert(part, depth + 1)));

        if (merged.Type == SchemaType.Unknown && merged.Properties.Count > 0)
            merged = merged with { Type = SchemaType.Object };
        else if (merged.Type == SchemaType.Unknown && merged.Items is not null)
            merged = merged with { Type = SchemaType.Array };

        return merged;
    }

    private IReadOnlyDictionary<string, ApiSchema> Properties(IOpenApiSchema schema, int depth)
    {
        if (schema.Properties is not { Count: > 0 } properties)
            return FrozenDictionary<string, ApiSchema>.Empty;

        var result = new Dictionary<string, ApiSchema>(properties.Count, StringComparer.Ordinal);
        foreach (var (name, property) in properties)
            result[name] = Convert(property, depth + 1);

        return result;
    }

    private static ApiSchema Merge(ApiSchema whole, ApiSchema part)
    {
        var properties = new Dictionary<string, ApiSchema>(whole.Properties, StringComparer.Ordinal);
        foreach (var (name, property) in part.Properties)
            properties.TryAdd(name, property);

        return whole with
        {
            Type = whole.Type == SchemaType.Unknown ? part.Type : whole.Type,
            Nullable = whole.Nullable || part.Nullable,
            Format = whole.Format ?? part.Format,
            Properties = properties,
            Required = whole.Required.Union(part.Required).ToFrozenSet(StringComparer.Ordinal),
            Items = whole.Items ?? part.Items,
            Enum = whole.Enum.Count > 0 ? whole.Enum : part.Enum,
            Example = whole.Example ?? part.Example,
            Default = whole.Default ?? part.Default,
            Minimum = whole.Minimum ?? part.Minimum,
            ExclusiveMinimum = whole.Minimum is null ? part.ExclusiveMinimum : whole.ExclusiveMinimum,
            Maximum = whole.Maximum ?? part.Maximum,
            ExclusiveMaximum = whole.Maximum is null ? part.ExclusiveMaximum : whole.ExclusiveMaximum,
            MinLength = whole.MinLength ?? part.MinLength,
            MaxLength = whole.MaxLength ?? part.MaxLength,
            MinItems = whole.MinItems ?? part.MinItems,
            Pattern = whole.Pattern ?? part.Pattern,
            ReadOnly = whole.ReadOnly || part.ReadOnly,
            WriteOnly = whole.WriteOnly || part.WriteOnly,
            Truncated = whole.Truncated || part.Truncated
        };
    }

    private static SchemaType TypeOf(IOpenApiSchema schema) => schema.Type switch
    {
        null => SchemaType.Unknown,
        var type when type.Value.HasFlag(JsonSchemaType.Object) => SchemaType.Object,
        var type when type.Value.HasFlag(JsonSchemaType.Array) => SchemaType.Array,
        var type when type.Value.HasFlag(JsonSchemaType.String) => SchemaType.String,
        var type when type.Value.HasFlag(JsonSchemaType.Integer) => SchemaType.Integer,
        var type when type.Value.HasFlag(JsonSchemaType.Number) => SchemaType.Number,
        var type when type.Value.HasFlag(JsonSchemaType.Boolean) => SchemaType.Boolean,
        _ => SchemaType.Unknown
    };

    // Microsoft.OpenApi 2.x marks Example obsolete in favour of Examples, but still reads a document's "example" keyword
    // into Example, in every OpenAPI version; Examples holds only the 3.1 "examples" keyword.
#pragma warning disable CS0618
    private static JsonNode? Example(IOpenApiSchema schema) => (schema.Example ?? schema.Examples?.FirstOrDefault())?.DeepClone();
#pragma warning restore CS0618

    private static decimal? Number(string? text) =>
        decimal.TryParse(text, NumberStyles.Float, CultureInfo.InvariantCulture, out var value) ? value : null;
}
