using System.Text;
using System.Text.Json;
using Feintlane.Engine;

namespace Feintlane.Probes;

/// <summary>
/// Compares answers about objects. Byte for byte by default. A JSON field is left out only when two reads of the same
/// object by its owner gave it different values: then its value says nothing about whose object it is.
/// </summary>
internal static class AnswerComparer
{
    private const string IdPlaceholder = "\u0000feintlane-id\u0000";

    private static readonly IReadOnlySet<string> NoFields = new HashSet<string>();

    /// <summary>
    /// The paths of the fields, such as <c>/meta/traceId</c>, whose values differ between two answers about the same
    /// object. Null when the two cannot be compared field by field: either is not whole or not JSON, or their shapes differ.
    /// </summary>
    public static IReadOnlySet<string>? ChangedFields(HttpExchange first, HttpExchange second)
    {
        if (!first.IsWhole() || !second.IsWhole() || first.StatusCode != second.StatusCode)
            return null;

        using var left = Parse(first);
        using var right = Parse(second);
        if (left is null || right is null)
            return null;

        var changed = new HashSet<string>(StringComparer.Ordinal);
        var sameShape = Walk(left.RootElement, right.RootElement, string.Empty, (path, one, other) =>
        {
            if (one.GetRawText() != other.GetRawText())
                changed.Add(path);

            return true;
        });

        return sameShape ? changed : null;
    }

    /// <summary>
    /// Whether <paramref name="left"/> and <paramref name="right"/> are whole answers with the same status and the same body,
    /// leaving out only the <paramref name="ignored"/> fields. With ids, a value equal to one of <paramref name="leftIds"/> on
    /// the left counts as equal to the value at the same place equal to the id at the same position of
    /// <paramref name="rightIds"/>: the way to see that two answers differ in nothing but the ids they were asked for.
    /// </summary>
    public static bool Same(
        HttpExchange left, HttpExchange right, IReadOnlySet<string>? ignored = null, IReadOnlyList<string>? leftIds = null, IReadOnlyList<string>? rightIds = null)
    {
        ignored ??= NoFields;
        if (!left.IsWhole() || !right.IsWhole() || left.StatusCode != right.StatusCode)
            return false;

        if (ignored.Count == 0 && leftIds is null)
            return left.ResponseBody.Span.SequenceEqual(right.ResponseBody.Span);

        using var one = Parse(left);
        using var other = Parse(right);
        if (one is null || other is null)
        {
            // Text that is not JSON has no fields to leave out. Replacing the id wherever it appears may replace more than
            // the id, which can only make the answers look more alike, and so report less.
            return ignored.Count == 0 && leftIds is not null && rightIds is not null && leftIds.Count == rightIds.Count
                && WithoutIds(Text(left), leftIds) == WithoutIds(Text(right), rightIds);
        }

        return Walk(one.RootElement, other.RootElement, string.Empty, (path, first, second) =>
            ignored.Contains(path) || first.GetRawText() == second.GetRawText() || AreIds(first, second, leftIds, rightIds));
    }

    /// <summary>
    /// Walks two JSON values side by side and asks <paramref name="leaf"/> about each pair of values that hold no others.
    /// False as soon as the shapes differ, or <paramref name="leaf"/> says false.
    /// </summary>
    private static bool Walk(JsonElement left, JsonElement right, string path, Func<string, JsonElement, JsonElement, bool> leaf)
    {
        var container = left.ValueKind is JsonValueKind.Object or JsonValueKind.Array;
        if (!container && right.ValueKind is not (JsonValueKind.Object or JsonValueKind.Array))
            return leaf(path, left, right);

        if (left.ValueKind != right.ValueKind)
            return false;

        if (left.ValueKind == JsonValueKind.Array)
        {
            if (left.GetArrayLength() != right.GetArrayLength())
                return false;

            var index = 0;
            foreach (var (one, other) in left.EnumerateArray().Zip(right.EnumerateArray()))
            {
                if (!Walk(one, other, $"{path}/{index++}", leaf))
                    return false;
            }

            return true;
        }

        var properties = left.EnumerateObject().ToList();
        var otherProperties = right.EnumerateObject().ToList();
        if (properties.Count != otherProperties.Count)
            return false;

        for (var index = 0; index < properties.Count; index++)
        {
            if (properties[index].Name != otherProperties[index].Name)
                return false;

            // A JSON Pointer: "~" and "/" in a name are escaped, so two different names never give one path.
            var name = properties[index].Name.Replace("~", "~0", StringComparison.Ordinal).Replace("/", "~1", StringComparison.Ordinal);
            if (!Walk(properties[index].Value, otherProperties[index].Value, $"{path}/{name}", leaf))
                return false;
        }

        return true;
    }

    private static bool AreIds(JsonElement left, JsonElement right, IReadOnlyList<string>? leftIds, IReadOnlyList<string>? rightIds)
    {
        if (leftIds is null || rightIds is null)
            return false;

        for (var index = 0; index < leftIds.Count && index < rightIds.Count; index++)
        {
            if (IsValue(left, leftIds[index]) && IsValue(right, rightIds[index]))
                return true;
        }

        return false;
    }

    // The longest id first, so that an id inside a longer one (1 in 1101) does not cut that one in pieces.
    private static string WithoutIds(string text, IReadOnlyList<string> ids) =>
        ids.Select((id, index) => (id, index)).OrderByDescending(pair => pair.id.Length)
            .Aggregate(text, (whole, pair) => whole.Replace(pair.id, $"{IdPlaceholder}{pair.index}", StringComparison.Ordinal));

    private static bool IsValue(JsonElement value, string id) => value.ValueKind switch
    {
        JsonValueKind.String => value.GetString() == id,
        JsonValueKind.Number => value.GetRawText() == id,
        _ => false
    };

    private static JsonDocument? Parse(HttpExchange exchange)
    {
        try
        {
            return JsonDocument.Parse(exchange.ResponseBody);
        }
        catch (JsonException)
        {
            return null;
        }
    }

    private static string Text(HttpExchange exchange) => Encoding.UTF8.GetString(exchange.ResponseBody.Span);
}
