using System.Net;

namespace Feintlane.Tests.Engine;

/// <summary>Holds every request until <see cref="Answer"/> is called, and counts them.</summary>
internal sealed class HeldHandler : HttpMessageHandler
{
    // Continuations run inside Answer, so the engine is done with the request when Answer returns.
    private readonly TaskCompletionSource<HttpResponseMessage> answer = new();
    private int requests;

    public int Requests => Volatile.Read(ref requests);

    public void Answer() => answer.TrySetResult(new HttpResponseMessage(HttpStatusCode.OK));

    protected override Task<HttpResponseMessage> SendAsync(HttpRequestMessage request, CancellationToken cancellationToken)
    {
        Interlocked.Increment(ref requests);
        return answer.Task;
    }
}
