using System.Text.Json.Nodes;
using Feintlane.Findings;

namespace Feintlane.Probes;

/// <summary>FA204: the endpoint accepts a token that says it is not signed at all (<c>"alg":"none"</c>).</summary>
internal sealed class UnsignedTokenAcceptedProbe : ForgedTokenProbe
{
    private static readonly string UnsignedHeader = JsonWebToken.Encode(new JsonObject { ["alg"] = "none", ["typ"] = "JWT" });

    public override AttackDescriptor Attack { get; } = new(
        "FA204", ApiRisk.BrokenAuthentication, Severity.Critical, "The endpoint accepts an unsigned token (alg none).");

    protected override string Forge(string headerSegment, string forgedPayload) => $"{UnsignedHeader}.{forgedPayload}.";

    protected override string Evidence(string identity) =>
        $"Feintlane took the claims of the token of '{identity}', added one, set the algorithm to \"none\" and removed the signature.";
}
