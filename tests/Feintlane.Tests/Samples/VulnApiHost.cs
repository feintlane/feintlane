using Microsoft.AspNetCore.Mvc.Testing;
using Microsoft.AspNetCore.Routing;
using Microsoft.Extensions.DependencyInjection;
using VulnApi;

namespace Feintlane.Tests.Samples;

/// <summary>The sample API running in-process, with the tokens a test needs. Tokens are made here, never stored.</summary>
public sealed class VulnApiHost : IDisposable
{
    /// <summary>The admin endpoints whose path does not say so, as <c>--admin-only</c> takes them.</summary>
    public const string AdminOnly = "/operations/*";

    /// <summary>The endpoints every signed-in user may read on purpose, as <c>--shared</c> takes them.</summary>
    public const string Shared = "/articles/*";

    private readonly WebApplicationFactory<BearerTokens> factory = new();

    /// <summary>A handler that sends requests straight to the in-process app, with no port and no network.</summary>
    public HttpMessageHandler CreateHandler() => factory.Server.CreateHandler();

    public HttpClient CreateClient() => factory.CreateClient(new WebApplicationFactoryClientOptions { AllowAutoRedirect = false });

    /// <summary>A token the API signed itself, good for <paramref name="lifetime"/> from now (negative: already expired).</summary>
    public string Token(string subject, TimeSpan lifetime) =>
        factory.Services.GetRequiredService<BearerTokens>().Issue(subject, lifetime);

    /// <summary>The credential of the user <c>alice</c>, as <c>--auth</c> takes it.</summary>
    public string Auth() => $"Bearer {Token("alice", TimeSpan.FromHours(1))}";

    /// <summary>The other identities a full scan needs, as <c>--identity</c> takes them: a second user and an expired token.</summary>
    public IReadOnlyList<string> OtherIdentities() =>
        [$"bob=Bearer {Token("bob", TimeSpan.FromHours(1))}", $"expired=Bearer {Token("alice", TimeSpan.FromHours(-1))}"];

    /// <summary>The admin, as <c>--admin</c> takes it.</summary>
    public string Admin() => $"admin=Bearer {Token("admin", TimeSpan.FromHours(1))}";

    /// <summary>Every method and route the app answers, such as <c>GET /reports/{id}</c>.</summary>
    public IReadOnlySet<string> Endpoints() =>
        factory.Services.GetRequiredService<EndpointDataSource>().Endpoints
            .OfType<RouteEndpoint>()
            .SelectMany(endpoint => (endpoint.Metadata.GetMetadata<HttpMethodMetadata>()?.HttpMethods ?? [])
                .Select(method => $"{method} {endpoint.RoutePattern.RawText}"))
            .ToHashSet(StringComparer.Ordinal);

    public void Dispose() => factory.Dispose();
}
