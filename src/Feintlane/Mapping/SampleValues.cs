using System.Text.Json.Nodes;

namespace Feintlane.Mapping;

/// <summary>
/// A valid value for a schema, so a request gets past the API's input checks and reaches the code an attack aims at.
/// Values are always the same for the same schema, so a finding can be reproduced; none looks like a real secret.
/// </summary>
internal static class SampleValues
{
    /// <summary>Objects deeper than this are sent empty: a valid request rarely needs more, and a schema may nest forever.</summary>
    public const int MaxDepth = 8;

    /// <summary>The most items put in a sample array, whatever its <c>minItems</c> says.</summary>
    public const int MaxItems = 3;

    private const string Text = "sample";

    /// <summary>The document's own example, default or first allowed value when it has one; otherwise one made from the type.</summary>
    public static JsonNode? For(ApiSchema schema, JsonNode? example = null) => For(schema, example, depth: 0);

    private static JsonNode? For(ApiSchema schema, JsonNode? example, int depth)
    {
        var given = example ?? schema.Example ?? schema.Default ?? schema.Enum.FirstOrDefault(value => value is not null);
        if (given is not null)
            return given.DeepClone();

        return schema.Type switch
        {
            SchemaType.String => JsonValue.Create(String(schema)),
            SchemaType.Integer => JsonValue.Create(Integer(schema)),
            SchemaType.Number => JsonValue.Create(Number(schema)),
            SchemaType.Boolean => JsonValue.Create(true),
            SchemaType.Array => Array(schema, depth),
            SchemaType.Object => Object(schema, depth),
            _ => JsonValue.Create(Text)
        };
    }

    private static string String(ApiSchema schema)
    {
        var value = schema.Format?.ToLowerInvariant() switch
        {
            "date-time" => "2026-01-01T00:00:00Z",
            "date" => "2026-01-01",
            "time" => "12:00:00",
            "uuid" or "guid" => "00000000-0000-4000-8000-000000000001",
            "email" => "user@example.com",
            "uri" or "url" or "uri-reference" => "https://example.com/",
            "hostname" => "example.com",
            "ipv4" => "192.0.2.1",
            "ipv6" => "2001:db8::1",
            "byte" => "c2FtcGxl",
            _ => Text
        };

        if (schema.MinLength is { } minLength && value.Length < minLength)
            value = value.PadRight(Math.Min(minLength, 1024), 'a');
        if (schema.MaxLength is { } maxLength && maxLength >= 0 && value.Length > maxLength)
            value = value[..maxLength];

        return value;
    }

    private static long Integer(ApiSchema schema)
    {
        decimal? lowest = schema.Minimum is { } minimum ? (schema.ExclusiveMinimum ? Math.Floor(minimum) + 1 : Math.Ceiling(minimum)) : null;
        decimal? highest = schema.Maximum is { } maximum ? (schema.ExclusiveMaximum ? Math.Ceiling(maximum) - 1 : Math.Floor(maximum)) : null;

        var value = 1m;
        if (value < lowest)
            value = lowest.Value;
        if (value > highest)
            value = highest.Value;

        return value is >= long.MinValue and <= long.MaxValue ? (long)value : 1;
    }

    private static decimal Number(ApiSchema schema)
    {
        var value = 1.5m;
        if (schema.Minimum is { } minimum && value <= minimum)
            value = minimum + (schema.ExclusiveMinimum ? 0.5m : 0);
        if (schema.Maximum is { } maximum && value >= maximum)
            value = maximum - (schema.ExclusiveMaximum ? 0.5m : 0);

        return value;
    }

    private static JsonArray Array(ApiSchema schema, int depth)
    {
        var array = new JsonArray();
        if (schema.Items is null || depth >= MaxDepth)
            return array;

        var count = Math.Clamp(schema.MinItems ?? 1, 1, MaxItems);
        for (var index = 0; index < count; index++)
            array.Add(For(schema.Items, null, depth + 1));

        return array;
    }

    private static JsonObject Object(ApiSchema schema, int depth)
    {
        var json = new JsonObject();
        if (depth >= MaxDepth)
            return json;

        // A property the server sets, such as an id, is left out: sending it is a different test (mass assignment). An
        // optional property that loops back to its own schema is left out too, or the sample would nest to the limit.
        foreach (var (name, property) in schema.Properties)
        {
            if (!property.ReadOnly && !(property.Truncated && !schema.Required.Contains(name)))
                json[name] = For(property, null, depth + 1);
        }

        return json;
    }
}
