namespace Feintlane;

/// <summary>
/// An attack that could not run on some endpoints, and why. A scan without findings proves nothing about these: the
/// report lists them so that silence never reads as safety.
/// </summary>
public sealed record UntestedAttack
{
    /// <summary>The attack, such as <c>FA101</c>.</summary>
    public required string AttackId { get; init; }

    /// <summary>
    /// What kept it from running, as a short code such as <c>needs-second-user</c>. Codes are listed in
    /// <c>docs/reports.md</c> and never renamed.
    /// </summary>
    public required string Reason { get; init; }

    /// <summary>What kept the attack from running, in a sentence.</summary>
    public required string Why { get; init; }

    /// <summary>What the user can do so that the next scan runs it.</summary>
    public required string Fix { get; init; }

    /// <summary>The endpoints it could not run on, such as <c>GET /orders/{id}</c>, in ordinal order.</summary>
    public required IReadOnlyList<string> Endpoints { get; init; }
}
