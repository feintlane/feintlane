using System.Text.Json;
using Microsoft.OpenApi;
using Microsoft.OpenApi.Reader;

namespace Feintlane.Mapping;

/// <summary>Reads an OpenAPI document that is already in memory into an <see cref="ApiMap"/>.</summary>
internal static class ApiDocumentReader
{
    private const string JsonFormat = "json";

    /// <summary>Reads <paramref name="document"/>; <paramref name="source"/> names it in an error, and must hold no secret.</summary>
    public static async Task<ApiMapResult> ReadAsync(MemoryStream document, string source, CancellationToken cancellationToken)
    {
        ArgumentNullException.ThrowIfNull(document);
        ArgumentNullException.ThrowIfNull(source);

        if (!StartsLikeJson(document))
            return ApiMapResult.Failure(ErrorCatalog.DocumentNotJson(source));

        // External references are never loaded: following one would send a request to a host the user did not name.
        var settings = new OpenApiReaderSettings { LoadExternalRefs = false, LeaveStreamOpen = true };

        ReadResult read;
        try
        {
            read = await OpenApiDocument.LoadAsync(document, JsonFormat, settings, cancellationToken).ConfigureAwait(false);
        }
        catch (OpenApiUnsupportedSpecVersionException)
        {
            return ApiMapResult.Failure(ErrorCatalog.DocumentVersionUnsupported(source));
        }

        if (read.Document is null || read.Diagnostic is null)
        {
            var first = read.Diagnostic?.Errors.FirstOrDefault();
            var detail = first is null ? "the reader gave no reason." : $"{(string.IsNullOrEmpty(first.Pointer) ? "" : first.Pointer + ": ")}{first.Message}";
            return ApiMapResult.Failure(ErrorCatalog.DocumentUnreadable(source, detail));
        }

        var map = new ApiMapBuilder().Build(read.Document, read.Diagnostic);
        return map.Endpoints.Count == 0
            ? ApiMapResult.Failure(ErrorCatalog.DocumentHasNoOperations(source))
            : ApiMapResult.Success(map with { PathLines = PathLines(Bytes(document)) });
    }

    /// <summary>The line of every key under the top-level <c>paths</c> object; empty if the text cannot be walked.</summary>
    internal static Dictionary<string, int> PathLines(ReadOnlySpan<byte> json)
    {
        var offsets = new List<(string Path, long Offset)>();
        try
        {
            var reader = new Utf8JsonReader(json, new JsonReaderOptions { CommentHandling = JsonCommentHandling.Skip, AllowTrailingCommas = true });
            while (reader.Read())
            {
                if (reader.TokenType != JsonTokenType.PropertyName || reader.CurrentDepth != 1)
                    continue;

                if (!reader.ValueTextEquals("paths"u8))
                {
                    reader.Skip();
                    continue;
                }

                reader.Read();
                if (reader.TokenType != JsonTokenType.StartObject)
                    break;

                while (reader.Read() && reader.TokenType == JsonTokenType.PropertyName)
                {
                    offsets.Add((reader.GetString()!, reader.TokenStartIndex));
                    reader.Skip();
                }

                break;
            }
        }
        catch (JsonException)
        {
            // The document was read already; without lines, reports point at the document as a whole.
            return [];
        }

        var lines = new Dictionary<string, int>(StringComparer.Ordinal);
        var line = 1;
        var counted = 0L;
        foreach (var (path, offset) in offsets.OrderBy(entry => entry.Offset))
        {
            line += json[(int)counted..(int)offset].Count((byte)'\n');
            counted = offset;
            lines.TryAdd(path, line);
        }

        return lines;
    }

    private static ReadOnlySpan<byte> Bytes(MemoryStream document) =>
        document.TryGetBuffer(out var buffer) ? buffer.AsSpan() : document.ToArray();

    // A JSON document is an object, so its first character after a byte order mark and white space is '{'.
    private static bool StartsLikeJson(MemoryStream document)
    {
        var bytes = Bytes(document);
        if (bytes.StartsWith("﻿"u8))
            bytes = bytes[3..];

        var start = bytes.IndexOfAnyExcept(" \t\r\n"u8);
        return start >= 0 && bytes[start] == (byte)'{';
    }
}
