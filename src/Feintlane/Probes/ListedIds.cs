using System.Globalization;
using System.Text.Json;
using Feintlane.Engine;

namespace Feintlane.Probes;

/// <summary>Reads the ids of the objects a list endpoint answered with.</summary>
internal static class ListedIds
{
    // Real ids are short. A longer value is not one, and would only make a request the server refuses.
    private const int MaxIdLength = 200;

    /// <summary>
    /// The ids in the answer, in its order; empty when it is not a complete JSON list. The list is the answer itself or
    /// the one array of objects inside it, as in <c>{"items": [...], "total": 2}</c>.
    /// </summary>
    /// <param name="list">The list endpoint's answer.</param>
    /// <param name="parameter">The name of the id in the item's path, such as <c>id</c> or <c>orderId</c>.</param>
    public static IReadOnlyList<string> Read(HttpExchange list, string parameter)
    {
        if (!list.Succeeded() || list.ResponseTruncated || list.ResponseBody.IsEmpty)
            return [];

        try
        {
            using var document = JsonDocument.Parse(list.ResponseBody);
            if (Items(document.RootElement) is not { } items)
                return [];

            // "orderId" and "order_id" are the same name; "order" may stand for "orderId"; most objects just say "id".
            var name = Normalized(parameter);
            string[] names = [name, name + "id", "id"];
            return [.. items.EnumerateArray().Select(item => Id(item, names)).OfType<string>()];
        }
        catch (JsonException)
        {
            return [];
        }
    }

    private static JsonElement? Items(JsonElement root)
    {
        if (root.ValueKind == JsonValueKind.Array)
            return root;

        if (root.ValueKind != JsonValueKind.Object)
            return null;

        // With two lists in one answer, nothing says which one holds the objects the item endpoint reads.
        var lists = root.EnumerateObject()
            .Select(property => property.Value)
            .Where(value => value.ValueKind == JsonValueKind.Array && value.GetArrayLength() > 0 && value[0].ValueKind == JsonValueKind.Object)
            .Take(2)
            .ToList();
        return lists.Count == 1 ? lists[0] : null;
    }

    private static string? Id(JsonElement item, string[] names)
    {
        if (item.ValueKind != JsonValueKind.Object)
            return null;

        foreach (var name in names)
        {
            foreach (var property in item.EnumerateObject())
            {
                if (Normalized(property.Name) == name && Text(property.Value) is { } id)
                    return id;
            }
        }

        return null;
    }

    private static string? Text(JsonElement value) => value.ValueKind switch
    {
        JsonValueKind.Number when value.TryGetInt64(out var number) => number.ToString(CultureInfo.InvariantCulture),
        JsonValueKind.String when value.GetString() is { } text && IsPathSegment(text) => text,
        _ => null
    };

    // The API chose this text and it goes into a URL, where "." and ".." would name another path.
    private static bool IsPathSegment(string text) =>
        text.Length is > 0 and <= MaxIdLength && text is not ("." or "..") && !text.Any(char.IsControl);

    private static string Normalized(string name) =>
        name.Replace("_", "", StringComparison.Ordinal).Replace("-", "", StringComparison.Ordinal).ToLowerInvariant();
}
