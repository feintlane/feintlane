namespace Feintlane.Reports;

/// <summary>
/// Writes a scan's result in one format. A report describes how to break into the API: write it only where the user
/// asked for it.
/// </summary>
public interface IReportWriter
{
    /// <summary>Writes <paramref name="result"/> to <paramref name="destination"/>, which the caller owns and closes.</summary>
    Task WriteAsync(ScanResult result, Stream destination, CancellationToken cancellationToken);
}
