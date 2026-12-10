namespace Feintlane.Cli;

/// <summary>Runs a scan. The command uses <see cref="FeintlaneScanner.ScanAsync"/>; tests scan an API in their own process.</summary>
internal delegate Task<ScanResult> ScanRunner(ScanOptions options, CancellationToken cancellationToken);
