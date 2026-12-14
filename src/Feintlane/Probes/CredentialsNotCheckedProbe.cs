using Feintlane.Engine;
using Feintlane.Findings;
using Feintlane.Mapping;

namespace Feintlane.Probes;

/// <summary>FA201: the document says the endpoint needs credentials, and it answers a request that has none.</summary>
internal sealed class CredentialsNotCheckedProbe : IProbe
{
    public AttackDescriptor Attack { get; } = new(
        "FA201", ApiRisk.BrokenAuthentication, Severity.High, "The endpoint answers a request without credentials.");

    public async Task<ProbeOutcome> ProbeAsync(ProbeContext context, ApiEndpoint endpoint, CancellationToken cancellationToken)
    {
        if (!endpoint.RequiresCredentials)
            return ProbeOutcome.None;

        var anonymous = await context.BaselineAsync(endpoint, Identity.Anonymous, cancellationToken).ConfigureAwait(false);
        return anonymous.Succeeded()
            ? ProbeOutcome.Found(context.Report(Attack, endpoint, anonymous, Identity.Anonymous,
                $"The document says {endpoint} needs credentials, but a request without any got {anonymous.StatusText()}."))
            : ProbeOutcome.None;
    }
}
