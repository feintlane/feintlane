using System.Globalization;

namespace Feintlane;

/// <summary>
/// Every error message the engine writes. A message says what went wrong and how to fix it, and names the document or
/// option involved; it never holds a secret, a header value or a response body (CLAUDE.md, rule 4).
/// </summary>
internal static class ErrorCatalog
{
    public static FeintlaneError DocumentFileNotFound(string path) => new(
        ErrorCodes.DocumentFileNotFound,
        $"The OpenAPI document '{path}' does not exist. Check the path given with --spec, or give the document's URL instead.");

    public static FeintlaneError DocumentTooLarge(string source, long limitBytes) => new(
        ErrorCodes.DocumentTooLarge,
        string.Create(CultureInfo.InvariantCulture,
            $"The OpenAPI document '{source}' is larger than {limitBytes / (1024 * 1024)} MiB, the most Feintlane reads. Check that --spec points at the OpenAPI document of the API and not at another file."));

    public static FeintlaneError DocumentNotJson(string source) => new(
        ErrorCodes.DocumentNotJson,
        $"The OpenAPI document '{source}' is not JSON. Feintlane reads OpenAPI documents in JSON; if yours is YAML, give the JSON form with --spec (most API frameworks serve both) or convert it.");

    public static FeintlaneError DocumentUnreadable(string source, string detail) => new(
        ErrorCodes.DocumentUnreadable,
        $"The OpenAPI document '{source}' could not be read as Swagger 2.0 or OpenAPI 3.0 or 3.1: {detail} Check that --spec points at the API's OpenAPI document, and fix the document if it does.");

    public static FeintlaneError DocumentVersionUnsupported(string source) => new(
        ErrorCodes.DocumentVersionUnsupported,
        $"The OpenAPI document '{source}' declares a version Feintlane does not read. Feintlane reads Swagger 2.0 and OpenAPI 3.0 and 3.1 documents; give one of those with --spec.");

    public static FeintlaneError DocumentHasNoOperations(string source) => new(
        ErrorCodes.DocumentHasNoOperations,
        $"The OpenAPI document '{source}' describes no operations, so there is nothing to scan. Check that --spec points at the API's full document and not at an empty or partial one.");

    public static FeintlaneError DocumentDownloadFailed(string url, int status) => new(
        ErrorCodes.DocumentDownloadFailed,
        string.Create(CultureInfo.InvariantCulture,
            $"The server answered {status} when Feintlane asked for the OpenAPI document at '{url}'. Check the URL given with --spec, and that the API is running and serves its document there."));

    public static FeintlaneError DocumentRedirected(string url, string location) => new(
        ErrorCodes.DocumentRedirected,
        $"The OpenAPI document at '{url}' answered with a redirect to '{location}'. Feintlane does not follow redirects, so that it never reaches a host you did not name; give the final URL with --spec.");
}
