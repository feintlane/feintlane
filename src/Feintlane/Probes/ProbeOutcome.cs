namespace Feintlane.Probes;

/// <summary>
/// How one attack on one endpoint ended: a proved hole, an attack that could not run there and why, or neither, when it
/// ran and proved nothing or does not apply to the endpoint.
/// </summary>
internal sealed record ProbeOutcome
{
    private ProbeOutcome(Finding? finding, UntestedReason? untested) => (Finding, Untested) = (finding, untested);

    /// <summary>The attack ran and proved nothing, or it does not apply to the endpoint.</summary>
    public static ProbeOutcome None { get; } = new(null, null);

    public Finding? Finding { get; }

    public UntestedReason? Untested { get; }

    public static ProbeOutcome Found(Finding finding)
    {
        ArgumentNullException.ThrowIfNull(finding);
        return new(finding, null);
    }

    public static ProbeOutcome NotTested(UntestedReason reason)
    {
        ArgumentNullException.ThrowIfNull(reason);
        return new(null, reason);
    }
}
