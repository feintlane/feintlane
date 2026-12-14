using System.Collections.Concurrent;
using System.Diagnostics;
using System.Text;
using Feintlane.Engine;
using Feintlane.Mapping;
using Microsoft.Extensions.Logging;
using Microsoft.Extensions.Logging.Abstractions;
using Microsoft.Extensions.Time.Testing;

namespace Feintlane.Tests.Engine;

public sealed class ScanHttpEngineTests
{
    [Fact]
    public async Task Every_request_names_feintlane_in_its_user_agent()
    {
        await using var api = await TargetApi.StartAsync();
        using var engine = Engine(api);

        await engine.SendAsync(Get("/orders"), Identity.Anonymous, CancellationToken.None);

        Assert.Equal(ProductInfo.UserAgent, Assert.Single(api.Requests).Headers["User-Agent"]);
        Assert.StartsWith($"Feintlane/{RepositoryFiles.Version()} ", ProductInfo.UserAgent, StringComparison.Ordinal);
    }

    [Theory]
    [InlineData("//evil.example/orders")]
    [InlineData("/%2F%2Fevil.example/orders")]
    [InlineData("/@evil.example/orders")]
    [InlineData("/orders?next=http://evil.example/")]
    public async Task No_path_can_lead_a_request_to_another_host(string path)
    {
        await using var api = await TargetApi.StartAsync();
        using var engine = Engine(api);

        await engine.SendAsync(Get(path), Identity.Anonymous, CancellationToken.None);

        Assert.Equal("localhost", Assert.Single(api.Requests).Host);
    }

    [Theory]
    [InlineData("http://evil.example/orders")]
    [InlineData("evil.example/orders")]
    public async Task A_request_that_does_not_start_at_the_target_is_refused_before_anything_is_sent(string path)
    {
        await using var api = await TargetApi.StartAsync();
        using var engine = Engine(api);

        var error = await Assert.ThrowsAsync<FeintlaneException>(() => engine.SendAsync(Get(path), Identity.Anonymous, CancellationToken.None));

        Assert.Equal(ErrorCodes.RequestOutOfScope, error.Error.Code);
        Assert.Empty(api.Requests);
        Assert.Equal(0, engine.RequestsSent);
    }

    [Fact]
    public async Task The_request_budget_is_never_exceeded_even_by_requests_racing_for_it()
    {
        await using var api = await TargetApi.StartAsync();
        using var engine = Engine(api, new HttpEngineOptions { RequestBudget = 5, MaxConcurrency = 8 });

        var exchanges = await Task.WhenAll(Enumerable.Range(0, 20).Select(_ => engine.SendAsync(Get("/orders"), Identity.Anonymous, CancellationToken.None)));

        Assert.Equal(5, api.Requests.Count);
        Assert.Equal(5, exchanges.Count(exchange => exchange.Outcome == ExchangeOutcome.Completed));
        Assert.Equal(15, exchanges.Count(exchange => exchange.Outcome == ExchangeOutcome.BudgetExhausted));
        Assert.Equal(5, engine.RequestsSent);
    }

    [Fact]
    public async Task No_more_requests_are_in_flight_at_once_than_allowed()
    {
        await using var api = await TargetApi.StartAsync();
        using var engine = Engine(api, new HttpEngineOptions { MaxConcurrency = 3 });

        await Task.WhenAll(Enumerable.Range(0, 12).Select(_ => engine.SendAsync(Get("/delay"), Identity.Anonymous, CancellationToken.None)));

        Assert.InRange(api.MaxInFlight, 1, 3);
    }

    [Fact]
    public async Task Safe_mode_sends_only_methods_that_change_nothing()
    {
        await using var api = await TargetApi.StartAsync();
        using var safe = Engine(api);
        using var full = Engine(api, new HttpEngineOptions { Mode = SafetyMode.Full });
        var create = new ApiRequest("POST", "/orders", [], "{}", MediaTypes.Json);

        var refused = await safe.SendAsync(create, Identity.Anonymous, CancellationToken.None);
        var trace = await safe.SendAsync(Get("/orders") with { Method = "TRACE" }, Identity.Anonymous, CancellationToken.None);

        Assert.Equal(ExchangeOutcome.NotAllowedInSafeMode, refused.Outcome);
        Assert.Equal(ExchangeOutcome.Completed, trace.Outcome);
        Assert.Equal("TRACE", Assert.Single(api.Requests).Method);

        Assert.Equal(ExchangeOutcome.Completed, (await full.SendAsync(create, Identity.Anonymous, CancellationToken.None)).Outcome);
    }

    [Fact]
    public async Task Each_identity_sends_its_own_credential_and_anonymous_sends_none()
    {
        var secret = Guid.NewGuid().ToString("N");
        var identities = IdentityParser.Parse($"Bearer {secret}", [$"keyed=header:X-Api-Key={secret}", $"linked=query:api_key={secret}", $"browser=cookie:session={secret}"]);
        await using var api = await TargetApi.StartAsync();
        using var engine = Engine(api);

        // Sequential: the API records requests in the order they arrive, and the test reads them in that order.
        foreach (var identity in identities)
            await engine.SendAsync(Get("/orders"), identity, CancellationToken.None);

        var requests = api.Requests.ToArray();
        Assert.False(requests[0].Headers.ContainsKey("Authorization"));
        Assert.Equal($"Bearer {secret}", requests[1].Headers["Authorization"]);
        Assert.Equal(secret, requests[2].Headers["X-Api-Key"]);
        Assert.Equal($"/orders?api_key={secret}", requests[3].Target);
        Assert.Equal($"session={secret}", requests[4].Headers["Cookie"]);
    }

    [Fact]
    public async Task A_header_the_request_sets_itself_wins_over_the_identitys()
    {
        await using var api = await TargetApi.StartAsync();
        using var engine = Engine(api);
        var identity = IdentityParser.Parse($"Bearer {Guid.NewGuid():N}", [])[1];

        await engine.SendAsync(Get("/orders", new KeyValuePair<string, string>("Authorization", "Bearer forged")), identity, CancellationToken.None);

        Assert.Equal("Bearer forged", Assert.Single(api.Requests).Headers["Authorization"]);
    }

    [Fact]
    public async Task A_redirect_is_returned_as_it_came_and_not_followed()
    {
        await using var api = await TargetApi.StartAsync();
        using var engine = Engine(api);

        var exchange = await engine.SendAsync(Get("/redirect"), Identity.Anonymous, CancellationToken.None);

        Assert.Equal(302, exchange.StatusCode);
        Assert.Contains(new KeyValuePair<string, string>("Location", "http://elsewhere.example/landed"), exchange.ResponseHeaders);
        Assert.Single(api.Requests);
    }

    [Fact]
    public async Task The_default_handler_follows_no_redirect_and_keeps_no_cookie_between_requests()
    {
        await using var api = await TargetApi.StartAsync(sockets: true);
        var options = new HttpEngineOptions();
        using var handler = DefaultHttpHandler.Create(options);
        using var engine = Engine(api, options, handler);

        var hop = await engine.SendAsync(Get("/hop"), Identity.Anonymous, CancellationToken.None);
        await engine.SendAsync(Get("/set-cookie"), Identity.Anonymous, CancellationToken.None);
        var cookies = await engine.SendAsync(Get("/cookies"), Identity.Anonymous, CancellationToken.None);

        Assert.Equal(302, hop.StatusCode);
        Assert.Equal(0, cookies.ResponseBody.Length);
        Assert.DoesNotContain(api.Requests, request => request.Target == "/landed");
    }

    [Fact]
    public async Task A_handler_that_follows_redirects_stops_the_scan()
    {
        await using var api = await TargetApi.StartAsync(sockets: true);
        using var handler = new SocketsHttpHandler { AllowAutoRedirect = true };
        using var engine = Engine(api, handler: handler);

        var error = await Assert.ThrowsAsync<FeintlaneException>(() => engine.SendAsync(Get("/hop"), Identity.Anonymous, CancellationToken.None));

        Assert.Equal(ErrorCodes.HandlerFollowsRedirects, error.Error.Code);
    }

    [Fact]
    public async Task A_request_that_takes_too_long_times_out_on_the_scans_clock()
    {
        var clock = new FakeTimeProvider();
        await using var api = await TargetApi.StartAsync();
        using var engine = Engine(api, time: clock);

        var sending = engine.SendAsync(Get("/slow"), Identity.Anonymous, CancellationToken.None);
        await api.SlowStarted.Task.WaitAsync(TimeSpan.FromSeconds(10));
        clock.Advance(HttpEngineOptions.DefaultRequestTimeout);
        var exchange = await sending.WaitAsync(TimeSpan.FromSeconds(10));

        Assert.Equal(ExchangeOutcome.TimedOut, exchange.Outcome);
        Assert.Null(exchange.StatusCode);
    }

    [Fact]
    public async Task A_request_waiting_for_its_turn_is_not_sent_when_its_turn_comes_after_the_cancellation()
    {
        using var handler = new HeldHandler();
        using var engine = new ScanHttpEngine(
            ScanTarget.Create("http://localhost", ownershipConfirmed: false), string.Empty, new HttpEngineOptions { MaxConcurrency = 1 },
            handler, TimeProvider.System, NullLogger.Instance);
        using var cancellation = new CancellationTokenSource();

        var first = engine.SendAsync(Get("/orders"), Identity.Anonymous, cancellation.Token);
        var waiting = engine.SendAsync(Get("/orders"), Identity.Anonymous, cancellation.Token);

        // The last callback registered runs first: the first request ends, and frees its slot, before the waiting one is told.
        using var registration = cancellation.Token.Register(handler.Answer);
        await cancellation.CancelAsync();

        await first;
        await Assert.ThrowsAnyAsync<OperationCanceledException>(() => waiting);
        Assert.Equal(1, handler.Requests);
    }

    [Fact]
    public async Task Cancelling_the_scan_stops_a_request_at_once()
    {
        await using var api = await TargetApi.StartAsync();
        using var engine = Engine(api);
        using var cancellation = new CancellationTokenSource();

        var sending = engine.SendAsync(Get("/slow"), Identity.Anonymous, cancellation.Token);
        await api.SlowStarted.Task.WaitAsync(TimeSpan.FromSeconds(10));
        await cancellation.CancelAsync();

        await Assert.ThrowsAnyAsync<OperationCanceledException>(() => sending.WaitAsync(TimeSpan.FromSeconds(10)));
    }

    [Fact]
    public async Task A_connection_that_fails_is_recorded_by_its_kind_and_not_its_message()
    {
        var options = new HttpEngineOptions();
        using var handler = DefaultHttpHandler.Create(options);
        using var engine = new ScanHttpEngine(ScanTarget.Create("http://127.0.0.1:1", false), "", options, handler, TimeProvider.System, NullLogger.Instance);

        var exchange = await engine.SendAsync(Get("/orders"), Identity.Anonymous, CancellationToken.None);

        Assert.Equal(ExchangeOutcome.Failed, exchange.Outcome);
        Assert.Equal(nameof(HttpRequestError.ConnectionError), exchange.FailureKind);
    }

    [Fact]
    public async Task A_body_longer_than_the_limit_is_cut_there_and_marked()
    {
        await using var api = await TargetApi.StartAsync();
        using var engine = Engine(api);

        var exchange = await engine.SendAsync(Get("/big"), Identity.Anonymous, CancellationToken.None);

        Assert.Equal(HttpEngineOptions.MaxResponseBytes, exchange.ResponseBody.Length);
        Assert.True(exchange.ResponseTruncated);
    }

    [Theory]
    [InlineData(0, 4, 10, ErrorCodes.RequestBudgetOutOfRange)]
    [InlineData(100_001, 4, 10, ErrorCodes.RequestBudgetOutOfRange)]
    [InlineData(1000, 0, 10, ErrorCodes.ConcurrencyOutOfRange)]
    [InlineData(1000, 33, 10, ErrorCodes.ConcurrencyOutOfRange)]
    [InlineData(1000, 4, 0.5, ErrorCodes.RequestTimeoutOutOfRange)]
    [InlineData(1000, 4, 121, ErrorCodes.RequestTimeoutOutOfRange)]
    public async Task Limits_out_of_range_are_refused_before_the_first_request(int budget, int concurrency, double timeoutSeconds, string code)
    {
        await using var api = await TargetApi.StartAsync();
        var options = new HttpEngineOptions { RequestBudget = budget, MaxConcurrency = concurrency, RequestTimeout = TimeSpan.FromSeconds(timeoutSeconds) };

        Assert.Equal(code, Assert.Throws<FeintlaneException>(() => Engine(api, options)).Error.Code);
        Assert.Empty(api.Requests);
    }

    [Fact]
    public async Task No_credential_reaches_a_log_a_span_or_an_exchange()
    {
        var secret = Guid.NewGuid().ToString("N");
        var identities = IdentityParser.Parse($"Bearer {secret}", [$"keyed=header:X-Api-Key={secret}", $"linked=query:api_key={secret}", $"browser=cookie:session={secret}"]);
        var logger = new CapturingLogger();
        var spans = new ConcurrentQueue<string>();
        using var listener = new ActivityListener
        {
            ShouldListenTo = source => source.Name == EngineTelemetry.SourceName,
            Sample = (ref ActivityCreationOptions<ActivityContext> _) => ActivitySamplingResult.AllDataAndRecorded,
            ActivityStopped = activity => spans.Enqueue($"{activity.DisplayName} {activity.StatusDescription} {string.Join(" ", activity.TagObjects.Select(tag => $"{tag.Key}={tag.Value}"))}")
        };
        ActivitySource.AddActivityListener(listener);
        var clock = new FakeTimeProvider();
        await using var api = await TargetApi.StartAsync();
        using var engine = Engine(api, new HttpEngineOptions { RequestBudget = 8 }, logger: logger, time: clock);

        var exchanges = new List<HttpExchange>();
        // Sequential: the last request spends the budget, which must happen after the others.
        foreach (var identity in identities)
        {
            exchanges.Add(await engine.SendAsync(Get("/orders"), identity, CancellationToken.None));
            exchanges.Add(await engine.SendAsync(Get("/redirect"), identity, CancellationToken.None));
        }

        exchanges.Add(await engine.SendAsync(Get("/orders"), identities[1], CancellationToken.None));

        var everything = new StringBuilder()
            .AppendJoin('\n', logger.Messages).AppendJoin('\n', spans)
            .AppendJoin('\n', exchanges.Select(exchange => $"{exchange} {exchange.Url} {Encoding.UTF8.GetString(exchange.ResponseBody.Span)}"))
            .ToString();
        Assert.Contains(ExchangeOutcome.BudgetExhausted, exchanges.Select(exchange => exchange.Outcome));
        Assert.NotEmpty(logger.Messages);
        Assert.NotEmpty(spans);
        Assert.DoesNotContain(secret, everything, StringComparison.Ordinal);
    }

    private static ScanHttpEngine Engine(TargetApi api, HttpEngineOptions? options = null, HttpMessageHandler? handler = null, TimeProvider? time = null, ILogger? logger = null) =>
        new(
            ScanTarget.Create(api.BaseAddress.ToString(), ownershipConfirmed: false),
            string.Empty,
            options ?? new HttpEngineOptions(),
            handler ?? api.CreateHandler(),
            time ?? TimeProvider.System,
            logger ?? NullLogger.Instance);

    private static ApiRequest Get(string path, params KeyValuePair<string, string>[] headers) => new("GET", path, headers, null, null);
}
