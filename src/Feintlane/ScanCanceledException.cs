namespace Feintlane;

/// <summary>
/// Thrown when a scan is cancelled. It stopped sending requests at once; <see cref="PartialResult"/> holds what it proved
/// before, so a report of it can still be written.
/// </summary>
public sealed class ScanCanceledException : OperationCanceledException
{
    /// <summary>A cancelled scan with what it proved before it stopped.</summary>
    public ScanCanceledException(ScanResult result, CancellationToken cancellationToken)
        : base(cancellationToken)
    {
        ArgumentNullException.ThrowIfNull(result);
        PartialResult = result;
    }

    /// <summary>The findings proved before the scan stopped; <see cref="ScanResult.Complete"/> is false.</summary>
    public ScanResult PartialResult { get; }
}
