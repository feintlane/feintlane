namespace Feintlane;

/// <summary>
/// The request that proves a finding, as a <c>curl</c> command for a POSIX shell, and the start of what the API answered.
/// Credentials in the command are read from the environment variables in <see cref="Variables"/>; credentials in the
/// response are masked.
/// </summary>
public sealed record FindingProof
{
    /// <summary>
    /// The command that sends the request again, such as <c>curl -i 'http://localhost:5080/orders' -H 'Authorization: Bearer '"$FEINTLANE_ALICE"</c>.
    /// Set the variables in <see cref="Variables"/> first.
    /// </summary>
    public required string Curl { get; init; }

    /// <summary>The environment variables the command reads, each with what to put in it.</summary>
    public required IReadOnlyList<ProofVariable> Variables { get; init; }

    /// <summary>
    /// <see langword="false"/> when part of the request was derived from a credential, such as a forged token, and had
    /// to be masked as <c>****</c>; the command then needs that part filled in before it sends the same request.
    /// </summary>
    public required bool CurlIsComplete { get; init; }

    /// <summary>The HTTP status the API answered with.</summary>
    public required int StatusCode { get; init; }

    /// <summary>The response headers, with cookie values and credentials masked.</summary>
    public required IReadOnlyList<KeyValuePair<string, string>> ResponseHeaders { get; init; }

    /// <summary>The start of the response body as text, with credentials masked; a binary body is described, not shown.</summary>
    public required string ResponseExcerpt { get; init; }

    /// <summary>The response body was longer than <see cref="ResponseExcerpt"/>.</summary>
    public required bool ResponseTruncated { get; init; }
}
