using System.Collections.Concurrent;

namespace Feintlane.Tests.Scanning;

/// <summary>Records the path and the Authorization header of every request that reaches the API.</summary>
internal sealed class RecordingHandler(HttpMessageHandler inner) : DelegatingHandler(inner)
{
    public ConcurrentQueue<(string Path, string? Authorization)> Requests { get; } = new();

    protected override Task<HttpResponseMessage> SendAsync(HttpRequestMessage request, CancellationToken cancellationToken)
    {
        Requests.Enqueue((request.RequestUri!.AbsolutePath, request.Headers.Authorization?.ToString()));
        return base.SendAsync(request, cancellationToken);
    }
}
