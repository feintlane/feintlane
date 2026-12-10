using Feintlane.Engine;
using Feintlane.Findings;
using Feintlane.Mapping;

namespace Feintlane.Probes;

/// <summary>
/// FA203: the endpoint refuses a request without credentials, and accepts a token that has expired. Runs only when the
/// user gives an identity whose token has expired: Feintlane cannot make one without the API's key.
/// </summary>
internal sealed class ExpiredTokenAcceptedProbe : IProbe
{
    public AttackDescriptor Attack { get; } = new(
        "FA203", ApiRisk.BrokenAuthentication, Severity.High, "The endpoint accepts an expired token.");

    public async Task<Finding?> ProbeAsync(ProbeContext context, ApiEndpoint endpoint, CancellationToken cancellationToken)
    {
        var now = context.Time.GetUtcNow();
        var expired = context.Identities.FirstOrDefault(identity =>
            JsonWebToken.Read(identity) is { } token && JsonWebToken.IsExpired(token.Payload, now));
        if (expired is null)
            return null;

        var anonymous = await context.BaselineAsync(endpoint, Identity.Anonymous, cancellationToken).ConfigureAwait(false);
        if (!anonymous.RefusedCredentials())
            return null;

        var exchange = await context.BaselineAsync(endpoint, expired, cancellationToken).ConfigureAwait(false);
        return exchange.Succeeded()
            ? context.Report(Attack, endpoint, exchange, expired,
                $"The token of '{expired.Name}' has expired. Without credentials the endpoint answered {anonymous.StatusText()}; with the expired token it answered {exchange.StatusText()}.")
            : null;
    }
}
