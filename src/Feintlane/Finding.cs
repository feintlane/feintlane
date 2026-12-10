namespace Feintlane;

/// <summary>
/// A hole Feintlane proved: a deterministic check confirmed it, and <see cref="Proof"/> holds the request that shows it
/// again. A finding never holds a credential.
/// </summary>
public sealed record Finding
{
    /// <summary>
    /// The attack that found it: <c>FA</c> and three digits, the first being the <see cref="ApiRisk"/> number. An id never
    /// changes meaning, so a report can be compared with an earlier one.
    /// </summary>
    public required string AttackId { get; init; }

    /// <summary>What is wrong, in one sentence, such as "The endpoint answers without credentials."</summary>
    public required string Title { get; init; }

    /// <summary>The OWASP API Security Top 10 category the hole belongs to.</summary>
    public required ApiRisk Risk { get; init; }

    /// <summary>How much harm the hole lets an attacker do.</summary>
    public required Severity Severity { get; init; }

    /// <summary>The method and path template of the endpoint, as the OpenAPI document writes it: <c>GET /orders/{id}</c>.</summary>
    public required string Endpoint { get; init; }

    /// <summary>The name of the identity the proving request was sent as, such as <c>anonymous</c> or <c>alice</c>.</summary>
    public required string Identity { get; init; }

    /// <summary>What the check saw that proves the hole, in one or two sentences.</summary>
    public required string Evidence { get; init; }

    /// <summary>The request that shows the hole, and what the API answered.</summary>
    public required FindingProof Proof { get; init; }
}
