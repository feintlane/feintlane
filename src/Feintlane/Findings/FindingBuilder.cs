using Feintlane.Engine;
using Feintlane.Mapping;

namespace Feintlane.Findings;

/// <summary>
/// Turns what a check proved into a <see cref="Finding"/>: the attack's id, risk and severity, the endpoint, the evidence,
/// and the exchange as a <c>curl</c> command and a response excerpt, with every credential of the scan masked.
/// </summary>
internal sealed class FindingBuilder(SecretMasker masker)
{
    public Finding Create(AttackDescriptor attack, ApiEndpoint endpoint, HttpExchange exchange, Identity identity, string evidence)
    {
        ArgumentNullException.ThrowIfNull(attack);
        ArgumentNullException.ThrowIfNull(endpoint);
        ArgumentNullException.ThrowIfNull(exchange);
        ArgumentNullException.ThrowIfNull(identity);
        ArgumentException.ThrowIfNullOrWhiteSpace(evidence);

        if (exchange.Outcome != ExchangeOutcome.Completed || exchange.StatusCode is not { } status)
            throw new FeintlaneException(ErrorCatalog.FindingWithoutAnswer(attack.Id));

        var (curl, variables, complete) = CurlCommand.For(exchange, identity, masker);
        var (excerpt, truncated) = ResponseExcerpt.Body(exchange, masker);

        return new Finding
        {
            AttackId = attack.Id,
            Title = attack.Title,
            Risk = attack.Risk,
            Severity = attack.Severity,
            Endpoint = endpoint.ToString(),
            Identity = identity.Name,
            Evidence = masker.Mask(evidence),
            Proof = new FindingProof
            {
                Curl = curl,
                Variables = variables,
                CurlIsComplete = complete,
                StatusCode = status,
                ResponseHeaders = ResponseExcerpt.Headers(exchange, masker),
                ResponseExcerpt = excerpt,
                ResponseTruncated = truncated
            }
        };
    }
}
