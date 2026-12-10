namespace Feintlane.Tests.Scanning;

/// <summary>Counts the requests that reach the API, the document's included, and can cancel a scan part way.</summary>
internal sealed class CountingHandler(HttpMessageHandler inner, int cancelAfter = int.MaxValue, CancellationTokenSource? cancellation = null)
    : DelegatingHandler(inner)
{
    private int requests;

    public int Requests => Volatile.Read(ref requests);

    protected override async Task<HttpResponseMessage> SendAsync(HttpRequestMessage request, CancellationToken cancellationToken)
    {
        var response = await base.SendAsync(request, cancellationToken);
        if (Interlocked.Increment(ref requests) == cancelAfter)
            await cancellation!.CancelAsync();

        return response;
    }
}
