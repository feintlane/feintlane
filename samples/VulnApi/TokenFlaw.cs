namespace VulnApi;

/// <summary>
/// The one mistake a token check makes. Each flawed check gets exactly one thing wrong and the rest right, so each hole
/// is found by exactly one attack.
/// </summary>
internal enum TokenFlaw
{
    /// <summary>The check is correct.</summary>
    None,

    /// <summary>The signature is never verified: a token whose claims were changed still gets in.</summary>
    SkipsSignature,

    /// <summary>The expiry is never read: a token stays good forever.</summary>
    SkipsExpiry,

    /// <summary>A token that declares <c>alg: none</c> needs no signature.</summary>
    AcceptsAlgNone
}
