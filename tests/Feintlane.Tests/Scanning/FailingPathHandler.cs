namespace Feintlane.Tests.Scanning;

/// <summary>Drops the connection of every request to one path, as a broken proxy in front of one service would.</summary>
internal sealed class FailingPathHandler(HttpMessageHandler inner, string path) : DelegatingHandler(inner)
{
    protected override Task<HttpResponseMessage> SendAsync(HttpRequestMessage request, CancellationToken cancellationToken) =>
        request.RequestUri!.AbsolutePath == path
            ? throw new HttpRequestException(HttpRequestError.ConnectionError)
            : base.SendAsync(request, cancellationToken);
}
