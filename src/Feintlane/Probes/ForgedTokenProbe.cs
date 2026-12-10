using Feintlane.Engine;
using Feintlane.Findings;
using Feintlane.Mapping;

namespace Feintlane.Probes;

/// <summary>
/// What FA202 and FA204 share: an endpoint that refuses a request without credentials and accepts a user's real token
/// is sent a token forged from it. A 2xx answer proves the endpoint trusted claims nobody signed.
/// </summary>
/// <remarks>
/// An endpoint that answers without credentials is left alone: FA201 reports that, and a forged token proves nothing more
/// there.
/// </remarks>
internal abstract class ForgedTokenProbe : IProbe
{
    public abstract AttackDescriptor Attack { get; }

    public async Task<Finding?> ProbeAsync(ProbeContext context, ApiEndpoint endpoint, CancellationToken cancellationToken)
    {
        if (JsonWebToken.FirstValid(context) is not { } token)
            return null;

        var anonymous = await context.BaselineAsync(endpoint, Identity.Anonymous, cancellationToken).ConfigureAwait(false);
        if (!anonymous.RefusedCredentials())
            return null;

        var real = await context.BaselineAsync(endpoint, token.Identity, cancellationToken).ConfigureAwait(false);
        if (!real.Succeeded())
            return null;

        var forged = Forge(token.HeaderSegment, JsonWebToken.ForgedPayload(token.Payload));
        var request = real.Request with
        {
            Headers = [.. real.Request.Headers, new("Authorization", $"Bearer {forged}")]
        };

        // The token belongs to the identity: sending as it keeps the report honest about whose token was forged, and the
        // request's own Authorization header replaces the real one.
        var exchange = await context.SendAsync(request, token.Identity, cancellationToken).ConfigureAwait(false);
        return exchange.Succeeded()
            ? context.Report(Attack, endpoint, exchange, token.Identity,
                $"{Evidence(token.Identity.Name)} Without credentials the endpoint answered {anonymous.StatusText()}; with the forged token it answered {exchange.StatusText()}.")
            : null;
    }

    /// <summary>The forged token, from the real token's header segment and claims Feintlane changed.</summary>
    protected abstract string Forge(string headerSegment, string forgedPayload);

    /// <summary>What was forged, for the finding.</summary>
    protected abstract string Evidence(string identity);
}
