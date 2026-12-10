using System.Collections.Concurrent;
using Microsoft.AspNetCore.Builder;
using Microsoft.AspNetCore.Hosting;
using Microsoft.AspNetCore.Http;
using Microsoft.AspNetCore.Http.Features;
using Microsoft.AspNetCore.TestHost;
using Microsoft.Extensions.Logging;

namespace Feintlane.Tests.Engine;

/// <summary>
/// A small API that records every request it receives, so a test can see exactly what the engine sent. It runs in-process
/// on a test server, or on real sockets on 127.0.0.1 when a test needs a real HTTP handler.
/// </summary>
public sealed class TargetApi : IAsyncDisposable
{
    public const int LargeBodyBytes = 2 * 1024 * 1024;

    private readonly WebApplication app;
    private int inFlight;
    private int maxInFlight;

    private TargetApi(WebApplication app) => this.app = app;

    public Uri BaseAddress { get; private set; } = new("http://localhost");

    public ConcurrentQueue<RecordedRequest> Requests { get; } = new();

    public TaskCompletionSource SlowStarted { get; } = new(TaskCreationOptions.RunContinuationsAsynchronously);

    public int MaxInFlight => Volatile.Read(ref maxInFlight);

    public static async Task<TargetApi> StartAsync(bool sockets = false)
    {
        var builder = WebApplication.CreateSlimBuilder();
        builder.Logging.ClearProviders();
        if (sockets)
            builder.WebHost.UseUrls("http://127.0.0.1:0");
        else
            builder.WebHost.UseTestServer();

        var app = builder.Build();
        var api = new TargetApi(app);

        app.Use(async (context, next) =>
        {
            context.Request.EnableBuffering();
            var body = await new StreamReader(context.Request.Body, leaveOpen: true).ReadToEndAsync();
            context.Request.Body.Position = 0;
            api.Requests.Enqueue(new RecordedRequest(
                context.Request.Method,
                context.Request.Host.Value ?? string.Empty,
                context.Features.Get<IHttpRequestFeature>()?.RawTarget is { Length: > 0 } raw ? raw : $"{context.Request.Path}{context.Request.QueryString}",
                context.Request.Headers.ToDictionary(header => header.Key, header => header.Value.ToString(), StringComparer.OrdinalIgnoreCase),
                body));
            await next(context);
        });

        app.MapGet("/slow", async (HttpContext context) =>
        {
            api.SlowStarted.TrySetResult();
            await Task.Delay(Timeout.Infinite, context.RequestAborted);
        });
        app.MapGet("/delay", async () =>
        {
            var now = Interlocked.Increment(ref api.inFlight);
            InterlockedMax(ref api.maxInFlight, now);
            await Task.Delay(50);
            Interlocked.Decrement(ref api.inFlight);
            return "done";
        });
        app.MapGet("/redirect", () => Results.Redirect("http://elsewhere.example/landed"));
        app.MapGet("/hop", () => Results.Redirect("/landed"));
        app.MapGet("/set-cookie", (HttpResponse response) =>
        {
            response.Cookies.Append("session", "set-by-the-server");
            return "set";
        });
        app.MapGet("/cookies", (HttpRequest request) => request.Headers.Cookie.ToString());
        app.MapGet("/big", () => Results.Bytes(new byte[LargeBodyBytes], "application/octet-stream"));
        // Answers with the request it got, headers and cookies included, the way TRACE does on a misconfigured server.
        app.Map("/echo", (HttpRequest request) => Results.Text(
            string.Join("\r\n", request.Headers.Select(header => $"{header.Key}: {header.Value}")), "message/http"));
        app.MapGet("/session", (HttpResponse response) =>
        {
            response.Cookies.Append("session", "server-session-value", new CookieOptions { HttpOnly = true, Path = "/" });
            return "signed in";
        });
        app.MapGet("/long", () => new string('x', 5000));
        app.Map("/{**path}", () => "ok");

        await app.StartAsync();
        if (sockets)
            api.BaseAddress = new Uri(app.Urls.Single());

        return api;
    }

    public HttpMessageHandler CreateHandler() => app.GetTestServer().CreateHandler();

    public ValueTask DisposeAsync() => app.DisposeAsync();

    private static void InterlockedMax(ref int target, int value)
    {
        int current;
        // Sequential: retrying a compare-and-swap until no other request got in between.
        while (value > (current = Volatile.Read(ref target)) && Interlocked.CompareExchange(ref target, value, current) != current)
        {
        }
    }
}
