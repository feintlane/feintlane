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
            : ApiMapResult.Success(map);
    }

    // A JSON document is an object, so its first character after a byte order mark and white space is '{'.
    private static bool StartsLikeJson(MemoryStream document)
    {
        ReadOnlySpan<byte> bytes = document.TryGetBuffer(out var buffer) ? buffer.AsSpan() : document.ToArray();
        if (bytes.StartsWith("﻿"u8))
            bytes = bytes[3..];

        var start = bytes.IndexOfAnyExcept(" \t\r\n"u8);
        return start >= 0 && bytes[start] == (byte)'{';
    }
}
