using Microsoft.AspNetCore.Builder;
using Microsoft.AspNetCore.Hosting;
using Microsoft.AspNetCore.TestHost;

namespace Feintlane.Tests.Mapping;

/// <summary>A small API running in-process that serves documents the way a misbehaving server would.</summary>
internal sealed class DocumentServer : IAsyncDisposable
{
    private readonly WebApplication app;

    private DocumentServer(WebApplication app) => this.app = app;

    public static async Task<DocumentServer> StartAsync(Action<WebApplication> map)
    {
        var builder = WebApplication.CreateSlimBuilder();
        builder.WebHost.UseTestServer();
        var app = builder.Build();
        map(app);
        await app.StartAsync();
        return new DocumentServer(app);
    }

    public HttpMessageInvoker CreateInvoker() => new(app.GetTestServer().CreateHandler());

    public ValueTask DisposeAsync() => app.DisposeAsync();
}
