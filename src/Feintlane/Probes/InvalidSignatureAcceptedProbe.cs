using Feintlane.Findings;

namespace Feintlane.Probes;

/// <summary>FA202: the endpoint accepts a token whose claims were changed and whose signature is not theirs.</summary>
internal sealed class InvalidSignatureAcceptedProbe : ForgedTokenProbe
{
    // Any bytes do: an API that checks signatures refuses all but the right ones. Zeros make the forgery obvious.
    private static readonly string Signature = System.Buffers.Text.Base64Url.EncodeToString(new byte[32]);

    public override AttackDescriptor Attack { get; } = new(
        "FA202", ApiRisk.BrokenAuthentication, Severity.Critical, "The endpoint accepts a token whose signature is not valid.");

    protected override string Forge(string headerSegment, string forgedPayload) => $"{headerSegment}.{forgedPayload}.{Signature}";

    protected override string Evidence(string identity) =>
        $"Feintlane took the token of '{identity}', added a claim and replaced the signature with zeros.";
}
