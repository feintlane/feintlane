using Feintlane.Engine;
using Feintlane.Mapping;
using Feintlane.Probes;
using Microsoft.Extensions.Logging.Abstractions;

namespace Feintlane;

/// <summary>Scans an API: reads its OpenAPI document, runs every attack on every endpoint and reports what it proved.</summary>
public static class FeintlaneScanner
{
    private const string SharedOption = "--shared";

    /// <summary>
    /// Scans the API <paramref name="options"/> name. A configuration mistake, such as a target that is not a URL or an
    /// identity without a credential, throws <see cref="FeintlaneException"/> before any request; a document that cannot
    /// be read, one without the endpoints <see cref="ScanOptions.AdminOnly"/> or <see cref="ScanOptions.Shared"/> name, or a target that answers no request
    /// is a failed result.
    /// </summary>
    /// <exception cref="FeintlaneException">The options are not usable.</exception>
    /// <exception cref="ScanCanceledException">The scan was cancelled while attacking; it holds the findings proved before.</exception>
    /// <exception cref="OperationCanceledException">The scan was cancelled before the document was read.</exception>
    public static async Task<ScanResult> ScanAsync(ScanOptions options, CancellationToken cancellationToken = default)
    {
        ArgumentNullException.ThrowIfNull(options);

        var engineOptions = EngineOptions(options);
        engineOptions.Validate();

        using var handler = DefaultHttpHandler.Create(engineOptions);
        return await ScanAsync(options, handler, TimeProvider.System, cancellationToken).ConfigureAwait(false);
    }

    /// <summary>Scans through <paramref name="handler"/>, which the caller owns and which must not follow redirects.</summary>
    internal static async Task<ScanResult> ScanAsync(ScanOptions options, HttpMessageHandler handler, TimeProvider time, CancellationToken cancellationToken)
    {
        ArgumentNullException.ThrowIfNull(options);
        ArgumentNullException.ThrowIfNull(handler);
        ArgumentNullException.ThrowIfNull(time);
        ArgumentException.ThrowIfNullOrWhiteSpace(options.Document);
        ArgumentException.ThrowIfNullOrWhiteSpace(options.Target);

        // Every configuration mistake surfaces here, before the document is fetched.
        var engineOptions = EngineOptions(options);
        engineOptions.Validate();
        var target = ScanTarget.Create(options.Target, options.TargetOwnershipConfirmed);
        var identities = IdentityParser.Parse(options.Auth, options.Identities, options.Admin);
        var adminEndpoints = AdminEndpoints.Create(options.AdminOnly);
        var shared = PathPatterns.Create(SharedOption, options.Shared);
        if (options.AdminOnly.Count > 0 && options.Admin is null)
            throw new FeintlaneException(ErrorCatalog.AdminOnlyWithoutAdmin());

        cancellationToken.ThrowIfCancellationRequested();
        var startedAt = time.GetUtcNow();
        var started = time.GetTimestamp();
        var document = DocumentName(options.Document);

        using var http = new HttpMessageInvoker(handler, disposeHandler: false);
        var loaded = await new ApiDocumentLoader(http, time).LoadAsync(options.Document, cancellationToken).ConfigureAwait(false);
        if (!loaded.Succeeded)
            return ScanResult.Failure(loaded.Errors);

        var map = loaded.Map;
        foreach (var patterns in new[] { adminEndpoints.Patterns, shared })
        {
            if (patterns.Unmatched(map) is { } unmatched)
                return ScanResult.Failure([ErrorCatalog.PathPatternMatchesNothing(patterns.Option, unmatched)]);
        }

        using var engine = new ScanHttpEngine(target, map.BasePath, engineOptions, handler, time, options.Logger ?? NullLogger.Instance);
        var context = new ProbeContext(map, identities, adminEndpoints, shared, engine, time);
        var run = await new ProbeRunner(ProbeCatalog.All).RunAsync(context, cancellationToken).ConfigureAwait(false);

        var traffic = engine.Traffic;
        var targetName = Redaction.Url(target.Origin).TrimEnd('/') + target.PathPrefix;

        // Without a single answer nothing was attacked: a clean report then would only say the API was down.
        if (!run.Cancelled && traffic.Sent > 0 && traffic.TimedOut + traffic.Failed == traffic.Sent)
            return ScanResult.Failure([ErrorCatalog.TargetUnreachable(targetName, traffic.Sent, traffic.TimedOut, traffic.Failed)]);

        var result = ScanResult.Success(
            document, targetName, map, run.Findings, run.NotTested, traffic, startedAt, time.GetElapsedTime(started), complete: !run.Cancelled);

        return run.Cancelled ? throw new ScanCanceledException(result, cancellationToken) : result;
    }

    private static HttpEngineOptions EngineOptions(ScanOptions options) => new()
    {
        RequestBudget = options.RequestBudget,
        MaxConcurrency = options.MaxConcurrency,
        RequestTimeout = options.RequestTimeout,
        Mode = options.Mode
    };

    private static string DocumentName(string document) =>
        Uri.TryCreate(document, UriKind.Absolute, out var url) && (url.Scheme == Uri.UriSchemeHttp || url.Scheme == Uri.UriSchemeHttps)
            ? Redaction.Url(url)
            : document;
}
