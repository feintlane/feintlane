using System.Diagnostics;
using System.Net.Http.Headers;
using System.Text;
using Feintlane.Mapping;
using Microsoft.Extensions.Logging;

namespace Feintlane.Engine;

/// <summary>
/// Sends every request of a scan, and is the only place that does. It builds each URL on the target and checks it, adds
/// the identity's credential, names Feintlane in the <c>User-Agent</c>, keeps to the safety mode, the request budget, the
/// number of requests at once and the timeout, and reads at most <see cref="HttpEngineOptions.MaxResponseBytes"/> of a
/// body. It never follows a redirect.
/// </summary>
internal sealed class ScanHttpEngine : IDisposable
{
    private const int ChunkBytes = 16 * 1024;

    private readonly ScanTarget target;
    private readonly string basePath;
    private readonly HttpEngineOptions options;
    private readonly HttpMessageInvoker http;
    private readonly TimeProvider time;
    private readonly ILogger logger;
    private readonly RequestBudget budget;
    private readonly SemaphoreSlim slots;
    private int budgetSpentLogged;
    private int notAllowed;
    private int overBudget;
    private int timedOut;
    private int failed;

    /// <param name="target">Where every request goes.</param>
    /// <param name="basePath">The map's base path, put in front of every request's path.</param>
    /// <param name="options">The limits of the scan's traffic; validated here.</param>
    /// <param name="handler">
    /// The handler requests go through. The caller owns it; it must not follow redirects. In-process tests pass the test
    /// server's handler; otherwise <see cref="DefaultHttpHandler.Create"/>.
    /// </param>
    /// <param name="time">The clock for timeouts and durations.</param>
    /// <param name="logger">Where the engine logs; never sees a credential.</param>
    public ScanHttpEngine(ScanTarget target, string basePath, HttpEngineOptions options, HttpMessageHandler handler, TimeProvider time, ILogger logger)
    {
        ArgumentNullException.ThrowIfNull(target);
        ArgumentNullException.ThrowIfNull(basePath);
        ArgumentNullException.ThrowIfNull(options);
        ArgumentNullException.ThrowIfNull(handler);
        ArgumentNullException.ThrowIfNull(time);
        ArgumentNullException.ThrowIfNull(logger);

        options.Validate();

        this.target = target;
        this.basePath = basePath;
        this.options = options;
        this.time = time;
        this.logger = logger;
        http = new HttpMessageInvoker(handler, disposeHandler: false);
        budget = new RequestBudget(options.RequestBudget);
        slots = new SemaphoreSlim(options.MaxConcurrency, options.MaxConcurrency);
    }

    public int RequestsSent => budget.Used;

    /// <summary>What the scan's traffic came to so far.</summary>
    public ScanTraffic Traffic => new()
    {
        RequestBudget = budget.Total,
        Sent = budget.Used,
        TimedOut = Volatile.Read(ref timedOut),
        Failed = Volatile.Read(ref failed),
        NotSentInSafeMode = Volatile.Read(ref notAllowed),
        NotSentOverBudget = Volatile.Read(ref overBudget)
    };

    public async Task<HttpExchange> SendAsync(ApiRequest request, Identity identity, CancellationToken cancellationToken)
    {
        ArgumentNullException.ThrowIfNull(request);
        ArgumentNullException.ThrowIfNull(identity);

        var url = target.Resolve(basePath, request.PathAndQuery);
        var exchange = new HttpExchange { Request = request, IdentityName = identity.Name, Url = url, Outcome = ExchangeOutcome.Completed };

        if (!options.Allows(request.Method))
        {
            Interlocked.Increment(ref notAllowed);
            EngineLog.NotAllowed(logger, request.Method, url.AbsolutePath);
            return exchange with { Outcome = ExchangeOutcome.NotAllowedInSafeMode };
        }

        if (!budget.TryTake())
        {
            Interlocked.Increment(ref overBudget);
            if (Interlocked.Exchange(ref budgetSpentLogged, 1) == 0)
                EngineLog.BudgetSpent(logger, budget.Total);

            return exchange with { Outcome = ExchangeOutcome.BudgetExhausted };
        }

        await slots.WaitAsync(cancellationToken).ConfigureAwait(false);
        try
        {
            // The wait can hand out a slot after the scan was cancelled, when one frees up before the cancellation gets here.
            cancellationToken.ThrowIfCancellationRequested();
            return await SendNowAsync(exchange, identity, cancellationToken).ConfigureAwait(false);
        }
        finally
        {
            slots.Release();
        }
    }

    public void Dispose()
    {
        http.Dispose();
        slots.Dispose();
    }

    private async Task<HttpExchange> SendNowAsync(HttpExchange exchange, Identity identity, CancellationToken cancellationToken)
    {
        var method = exchange.Request.Method;
        var path = exchange.Url.AbsolutePath;

        using var activity = EngineTelemetry.Source.StartActivity("feintlane.request", ActivityKind.Client);
        activity?.SetTag("http.request.method", method);
        activity?.SetTag("server.address", exchange.Url.Host);
        activity?.SetTag("url.path", path);
        activity?.SetTag("feintlane.identity", identity.Name);

        using var timeout = new CancellationTokenSource(options.RequestTimeout, time);
        using var linked = CancellationTokenSource.CreateLinkedTokenSource(cancellationToken, timeout.Token);
        using var message = Message(exchange.Request, identity, exchange.Url);
        var sent = message.RequestUri;
        var started = time.GetTimestamp();

        try
        {
            using var response = await http.SendAsync(message, linked.Token).ConfigureAwait(false);

            // A handler that follows redirects rewrites the request's URL as it goes, and has already sent the next
            // request; all that is left is to stop the scan.
            if (response.RequestMessage?.RequestUri is { } final && final != sent)
                throw new FeintlaneException(ErrorCatalog.HandlerFollowsRedirects());

            var (body, truncated) = await ReadBodyAsync(response.Content, linked.Token).ConfigureAwait(false);
            var elapsed = time.GetElapsedTime(started);
            var status = (int)response.StatusCode;

            activity?.SetTag("http.response.status_code", status);
            EngineLog.Answered(logger, method, path, identity.Name, status, (long)elapsed.TotalMilliseconds);

            return exchange with
            {
                StatusCode = status,
                ResponseHeaders = Headers(response),
                ResponseBody = body,
                ResponseTruncated = truncated,
                Elapsed = elapsed
            };
        }
        catch (Exception exception) when (exception is OperationCanceledException or IOException or HttpRequestException && linked.IsCancellationRequested)
        {
            // A handler may report a stopped request as an I/O failure, as the test server does: stopped is stopped.
            if (cancellationToken.IsCancellationRequested)
                throw new OperationCanceledException(cancellationToken);

            Interlocked.Increment(ref timedOut);
            activity?.SetStatus(ActivityStatusCode.Error, nameof(ExchangeOutcome.TimedOut));
            EngineLog.TimedOut(logger, method, path, identity.Name, options.RequestTimeout.TotalSeconds);
            return exchange with { Outcome = ExchangeOutcome.TimedOut, Elapsed = time.GetElapsedTime(started) };
        }
        catch (HttpRequestException exception)
        {
            // The message is never kept: it can hold the URL, with a credential in its query, or a proxy's password.
            var kind = exception.HttpRequestError.ToString();
            Interlocked.Increment(ref failed);
            activity?.SetStatus(ActivityStatusCode.Error, kind);
            EngineLog.Failed(logger, method, path, identity.Name, kind);
            return exchange with { Outcome = ExchangeOutcome.Failed, FailureKind = kind, Elapsed = time.GetElapsedTime(started) };
        }
    }

    private static HttpRequestMessage Message(ApiRequest request, Identity identity, Uri url)
    {
        var credential = identity.Credential;
        var message = new HttpRequestMessage(new HttpMethod(request.Method), credential?.Location == CredentialLocation.Query ? WithQuery(url, credential) : url);
        message.Headers.TryAddWithoutValidation("User-Agent", ProductInfo.UserAgent);

        string? cookie = null;
        if (credential?.Location == CredentialLocation.Header)
            message.Headers.TryAddWithoutValidation(credential.Name, credential.Value.Reveal());
        else if (credential?.Location == CredentialLocation.Cookie)
            cookie = $"{credential.Name}={credential.Value.Reveal()}";

        if (request.Body is not null)
            message.Content = new StringContent(request.Body, Encoding.UTF8, MediaTypeHeaderValue.Parse(request.MediaType ?? MediaTypes.Json));

        // A header the request sets itself wins over the identity's: an attack may send a forged token on purpose.
        foreach (var (name, value) in request.Headers)
        {
            if (string.Equals(name, "Cookie", StringComparison.OrdinalIgnoreCase))
            {
                cookie = cookie is null ? value : $"{cookie}; {value}";
            }
            else if (name.StartsWith("Content-", StringComparison.OrdinalIgnoreCase))
            {
                if (message.Content is not null)
                {
                    message.Content.Headers.Remove(name);
                    message.Content.Headers.TryAddWithoutValidation(name, value);
                }
            }
            else
            {
                message.Headers.Remove(name);
                message.Headers.TryAddWithoutValidation(name, value);
            }
        }

        if (cookie is not null)
            message.Headers.TryAddWithoutValidation("Cookie", cookie);

        return message;
    }

    private static Uri WithQuery(Uri url, Credential credential)
    {
        var separator = url.Query.Length == 0 ? "?" : "&";
        return new Uri($"{url.AbsoluteUri}{separator}{Uri.EscapeDataString(credential.Name)}={Uri.EscapeDataString(credential.Value.Reveal())}");
    }

    private static List<KeyValuePair<string, string>> Headers(HttpResponseMessage response) =>
        [.. response.Headers.Concat(response.Content.Headers).Select(header => new KeyValuePair<string, string>(header.Key, string.Join(", ", header.Value)))];

    private static async Task<(ReadOnlyMemory<byte> Body, bool Truncated)> ReadBodyAsync(HttpContent content, CancellationToken cancellationToken)
    {
        await using var stream = await content.ReadAsStreamAsync(cancellationToken).ConfigureAwait(false);
        var body = new byte[HttpEngineOptions.MaxResponseBytes];
        var length = 0;

        int read;
        // Sequential: reading from one stream.
        while (length < body.Length && (read = await stream.ReadAsync(body.AsMemory(length, Math.Min(ChunkBytes, body.Length - length)), cancellationToken).ConfigureAwait(false)) > 0)
            length += read;

        // Whether more follows is known from one more byte; the rest is never read.
        var truncated = length == body.Length && await stream.ReadAsync(new byte[1], cancellationToken).ConfigureAwait(false) > 0;
        return (body.AsMemory(0, length), truncated);
    }
}
