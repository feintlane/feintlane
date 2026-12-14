using System.Collections.Concurrent;
using Feintlane.Engine;
using Feintlane.Findings;
using Feintlane.Mapping;

namespace Feintlane.Probes;

/// <summary>
/// What every probe of one scan shares: the map, the identities, the engine that sends their requests, and the sample
/// request of each endpoint as each identity, sent once however many probes look at it.
/// </summary>
internal sealed class ProbeContext(
    ApiMap map, IReadOnlyList<Identity> identities, AdminEndpoints adminEndpoints, PathPatterns shared, ScanHttpEngine engine, TimeProvider time)
{
    private readonly ConcurrentDictionary<(ApiEndpoint, string), Lazy<Task<HttpExchange>>> baselines = new();
    private readonly ConcurrentDictionary<(string, string, string), Lazy<Task<HttpExchange>>> reads = new();
    private readonly FindingBuilder findings = new(new SecretMasker(identities));

    public ApiMap Map { get; } = map;

    /// <summary>The anonymous identity first, then the ones the user gave, the admin last.</summary>
    public IReadOnlyList<Identity> Identities { get; } = identities;

    /// <summary>The ordinary signed-in users: not the admin, and no one whose token has expired.</summary>
    public IReadOnlyList<Identity> Users { get; } = [.. identities.Where(identity =>
        identity is { Credential: not null, IsAdmin: false }
        && !(JsonWebToken.Read(identity) is { } token && JsonWebToken.IsExpired(token.Payload, time.GetUtcNow())))];

    public Identity? Admin { get; } = identities.FirstOrDefault(identity => identity.IsAdmin);

    public AdminEndpoints AdminEndpoints { get; } = adminEndpoints;

    /// <summary>The paths every signed-in user may read on purpose: no attack on whose object it is runs on them.</summary>
    public PathPatterns Shared { get; } = shared;

    public TimeProvider Time { get; } = time;

    /// <summary>The endpoint's sample request sent as <paramref name="identity"/>; sent once per scan, then shared.</summary>
    public Task<HttpExchange> BaselineAsync(ApiEndpoint endpoint, Identity identity, CancellationToken cancellationToken) =>
        baselines.GetOrAdd(
            (endpoint, identity.Name),
            _ => new Lazy<Task<HttpExchange>>(() => engine.SendAsync(SampleRequestBuilder.For(endpoint), identity, cancellationToken))).Value;

    /// <summary>
    /// <paramref name="request"/>, a read that changes nothing such as a list, sent as <paramref name="identity"/> once per
    /// scan and then shared, so attacks on several endpoints under one list do not ask for it again.
    /// </summary>
    public Task<HttpExchange> ReadOnceAsync(ApiRequest request, Identity identity, CancellationToken cancellationToken)
    {
        ArgumentNullException.ThrowIfNull(request);
        ArgumentNullException.ThrowIfNull(identity);

        return reads.GetOrAdd(
            (request.Method, request.PathAndQuery, identity.Name),
            _ => new Lazy<Task<HttpExchange>>(() => engine.SendAsync(request, identity, cancellationToken))).Value;
    }

    /// <summary>
    /// The identity to send a request as when the attack does not care who sends it: anonymous, unless the endpoint wants
    /// credentials and the user gave some, so the request gets past the login to the code behind it.
    /// </summary>
    public Identity Caller(ApiEndpoint endpoint) =>
        endpoint.RequiresCredentials
            ? Identities.FirstOrDefault(identity => identity.Credential is not null) ?? Identity.Anonymous
            : Identity.Anonymous;

    public Task<HttpExchange> SendAsync(ApiRequest request, Identity identity, CancellationToken cancellationToken) =>
        engine.SendAsync(request, identity, cancellationToken);

    public Finding Report(AttackDescriptor attack, ApiEndpoint endpoint, HttpExchange exchange, Identity identity, string evidence) =>
        findings.Create(attack, endpoint, exchange, identity, evidence);
}
