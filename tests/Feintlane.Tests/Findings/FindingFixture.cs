using Feintlane.Engine;
using Feintlane.Findings;
using Feintlane.Mapping;
using Feintlane.Tests.Engine;
using Microsoft.Extensions.Logging.Abstractions;

namespace Feintlane.Tests.Findings;

/// <summary>Sends a request through the real engine to a <see cref="TargetApi"/> and turns the exchange into a finding.</summary>
internal static class FindingFixture
{
    public static readonly AttackDescriptor Attack = new("FA899", ApiRisk.SecurityMisconfiguration, Severity.Low, "A test finding.");

    public static async Task<Finding> FindAsync(TargetApi api, ApiRequest request, Identity identity, IReadOnlyList<Identity> identities, HttpMessageHandler? handler = null)
    {
        using var engine = new ScanHttpEngine(
            ScanTarget.Create(api.BaseAddress.ToString(), ownershipConfirmed: false),
            string.Empty,
            new HttpEngineOptions { Mode = SafetyMode.Full },
            handler ?? api.CreateHandler(),
            TimeProvider.System,
            NullLogger.Instance);

        var exchange = await engine.SendAsync(request, identity, CancellationToken.None);
        var endpoint = new ApiEndpoint { Method = request.Method, Path = request.PathAndQuery.Split('?')[0], Parameters = [], Security = [] };
        return new FindingBuilder(new SecretMasker(identities)).Create(Attack, endpoint, exchange, identity, "The check saw what it needed.");
    }
}
