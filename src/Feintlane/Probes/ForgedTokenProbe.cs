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

    public async Task<ProbeOutcome> ProbeAsync(ProbeContext context, ApiEndpoint endpoint, CancellationToken cancellationToken)
    {
        // Credentials that are not JSON Web Tokens, such as API keys, cannot be forged this way: the attack does not apply.
        if (JsonWebToken.FirstValid(context) is not { } token)
        {
            return endpoint.RequiresCredentials && context.Users.Count == 0
                ? ProbeOutcome.NotTested(UntestedReason.NeedsUser)
                : ProbeOutcome.None;
        }

        var anonymous = await context.BaselineAsync(endpoint, Identity.Anonymous, cancellationToken).ConfigureAwait(false);
        if (!anonymous.RefusedCredentials())
            return ProbeOutcome.None;

        var real = await context.BaselineAsync(endpoint, token.Identity, cancellationToken).ConfigureAwait(false);
        if (!real.Succeeded())
        {
            return real.Outcome != ExchangeOutcome.Completed ? ProbeOutcome.None
                : real.RefusedCredentials() ? ProbeOutcome.NotTested(UntestedReason.UserRefused)
                : ProbeOutcome.NotTested(UntestedReason.NothingToCompare);
        }

        var forged = Forge(token.HeaderSegment, JsonWebToken.ForgedPayload(token.Payload));
        var request = real.Request with
        {
            Headers = [.. real.Request.Headers, new("Authorization", $"Bearer {forged}")]
        };

        // The token belongs to the identity: sending as it keeps the report honest about whose token was forged, and the
        // request's own Authorization header replaces the real one.
        var exchange = await context.SendAsync(request, token.Identity, cancellationToken).ConfigureAwait(false);
        return exchange.Succeeded()
            ? ProbeOutcome.Found(context.Report(Attack, endpoint, exchange, token.Identity,
                $"{Evidence(token.Identity.Name)} Without credentials the endpoint answered {anonymous.StatusText()}; with the forged token it answered {exchange.StatusText()}."))
            : ProbeOutcome.None;
    }

    /// <summary>The forged token, from the real token's header segment and claims Feintlane changed.</summary>
    protected abstract string Forge(string headerSegment, string forgedPayload);

    /// <summary>What was forged, for the finding.</summary>
    protected abstract string Evidence(string identity);
}
