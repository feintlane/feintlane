using System.Buffers;
using System.Net;
using System.Net.Http.Headers;

namespace Feintlane.Mapping;

/// <summary>
/// Loads an OpenAPI document from a file or a URL and reads it. A document is untrusted input: it is read only up to
/// <see cref="MaxDocumentBytes"/>, and a redirect is reported, never followed.
/// </summary>
/// <param name="http">
/// Sends the request for a document given by URL. The caller owns it and its handler: the engine never creates an
/// <see cref="HttpClient"/> of its own.
/// </param>
/// <param name="time">The clock for the download's timeout; the system clock when left out.</param>
internal sealed class ApiDocumentLoader(HttpMessageInvoker http, TimeProvider? time = null)
{
    /// <summary>How long a document may take to arrive, longer than any request of the scan: documents are large.</summary>
    public static readonly TimeSpan DownloadTimeout = TimeSpan.FromSeconds(60);

    /// <summary>The largest document read. Large public APIs publish documents of a few MiB.</summary>
    public const int MaxDocumentBytes = 16 * 1024 * 1024;

    private const int ChunkBytes = 81920;

    /// <summary>Loads the document at <paramref name="location"/>: an <c>http</c> or <c>https</c> URL, or a file path.</summary>
    public Task<ApiMapResult> LoadAsync(string location, CancellationToken cancellationToken)
    {
        ArgumentException.ThrowIfNullOrWhiteSpace(location);

        return Uri.TryCreate(location, UriKind.Absolute, out var url) && (url.Scheme == Uri.UriSchemeHttp || url.Scheme == Uri.UriSchemeHttps)
            ? LoadUrlAsync(url, cancellationToken)
            : LoadFileAsync(location, cancellationToken);
    }

    private static async Task<ApiMapResult> LoadFileAsync(string path, CancellationToken cancellationToken)
    {
        if (!File.Exists(path))
            return ApiMapResult.Failure(ErrorCatalog.DocumentFileNotFound(path));

        await using var file = new FileStream(path, FileMode.Open, FileAccess.Read, FileShare.Read, ChunkBytes, useAsync: true);
        if (file.Length > MaxDocumentBytes)
            return ApiMapResult.Failure(ErrorCatalog.DocumentTooLarge(path, MaxDocumentBytes));

        using var document = await ReadCappedAsync(file, cancellationToken).ConfigureAwait(false);
        return document is null
            ? ApiMapResult.Failure(ErrorCatalog.DocumentTooLarge(path, MaxDocumentBytes))
            : await ApiDocumentReader.ReadAsync(document, path, cancellationToken).ConfigureAwait(false);
    }

    private async Task<ApiMapResult> LoadUrlAsync(Uri url, CancellationToken cancellationToken)
    {
        var source = Redaction.Url(url);

        using var request = new HttpRequestMessage(HttpMethod.Get, url);
        request.Headers.UserAgent.ParseAdd(ProductInfo.UserAgent);
        request.Headers.Accept.Add(new MediaTypeWithQualityHeaderValue(MediaTypes.Json));

        using var timeout = new CancellationTokenSource(DownloadTimeout, time ?? TimeProvider.System);
        using var linked = CancellationTokenSource.CreateLinkedTokenSource(cancellationToken, timeout.Token);
        try
        {
            return await DownloadAsync(request, url, source, linked.Token).ConfigureAwait(false);
        }
        catch (Exception exception) when (exception is OperationCanceledException or IOException or HttpRequestException && linked.IsCancellationRequested)
        {
            // A handler may report a stopped request as an I/O failure, as the test server does: stopped is stopped.
            if (cancellationToken.IsCancellationRequested)
                throw new OperationCanceledException(cancellationToken);

            return ApiMapResult.Failure(ErrorCatalog.DocumentDownloadTimedOut(source, DownloadTimeout));
        }
        catch (HttpRequestException exception)
        {
            // The message is never kept: it can hold the URL with its query, or a proxy's password.
            return ApiMapResult.Failure(ErrorCatalog.DocumentUnreachable(source, exception.HttpRequestError.ToString()));
        }
    }

    private async Task<ApiMapResult> DownloadAsync(HttpRequestMessage request, Uri url, string source, CancellationToken cancellationToken)
    {
        using var response = await http.SendAsync(request, cancellationToken).ConfigureAwait(false);

        if (IsRedirect(response.StatusCode))
        {
            var location = response.Headers.Location is { } target ? Redaction.Url(target.IsAbsoluteUri ? target : new Uri(url, target)) : "(no location)";
            return ApiMapResult.Failure(ErrorCatalog.DocumentRedirected(source, location));
        }

        if (!response.IsSuccessStatusCode)
            return ApiMapResult.Failure(ErrorCatalog.DocumentDownloadFailed(source, (int)response.StatusCode));

        if (response.Content.Headers.ContentLength > MaxDocumentBytes)
            return ApiMapResult.Failure(ErrorCatalog.DocumentTooLarge(source, MaxDocumentBytes));

        await using var body = await response.Content.ReadAsStreamAsync(cancellationToken).ConfigureAwait(false);
        using var document = await ReadCappedAsync(body, cancellationToken).ConfigureAwait(false);
        return document is null
            ? ApiMapResult.Failure(ErrorCatalog.DocumentTooLarge(source, MaxDocumentBytes))
            : await ApiDocumentReader.ReadAsync(document, source, cancellationToken).ConfigureAwait(false);
    }

    private static bool IsRedirect(HttpStatusCode status) => (int)status is >= 300 and < 400 and not 304;

    /// <summary>The whole stream in memory, or <see langword="null"/> when it is longer than <see cref="MaxDocumentBytes"/>.</summary>
    private static async Task<MemoryStream?> ReadCappedAsync(Stream source, CancellationToken cancellationToken)
    {
        var document = new MemoryStream();
        var chunk = ArrayPool<byte>.Shared.Rent(ChunkBytes);
        try
        {
            int read;
            // Sequential: reading from one stream.
            while ((read = await source.ReadAsync(chunk.AsMemory(0, ChunkBytes), cancellationToken).ConfigureAwait(false)) > 0)
            {
                if (document.Length + read > MaxDocumentBytes)
                {
                    await document.DisposeAsync().ConfigureAwait(false);
                    return null;
                }

                document.Write(chunk, 0, read);
            }
        }
        finally
        {
            ArrayPool<byte>.Shared.Return(chunk);
        }

        document.Position = 0;
        return document;
    }
}
