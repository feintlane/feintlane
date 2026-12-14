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

    public static FeintlaneError IdentityMalformed(string identity) => new(
        ErrorCodes.IdentityMalformed,
        $"The credential of {identity} could not be read. Give it as 'Bearer <token>', 'Basic <credentials>', a bare token, 'header:<Name>=<value>', 'query:<name>=<value>' or 'cookie:<name>=<value>'.");

    public static FeintlaneError IdentityNameInvalid(string identity) => new(
        ErrorCodes.IdentityNameInvalid,
        $"{identity} has no usable name. Give each identity as <name>=<credential> with --identity or --admin, where the name is 1 to 32 letters, digits, '-' or '_', and is not 'anonymous' (Feintlane always scans as anonymous too).");

    public static FeintlaneError IdentityNameRepeated(string name) => new(
        ErrorCodes.IdentityNameRepeated,
        $"The identity name '{name}' is given more than once. Give each identity a name of its own; --auth uses the name 'default'.");

    public static FeintlaneError TargetInvalid() => new(
        ErrorCodes.TargetInvalid,
        "The target given with --target is not an absolute http or https URL without user name, password, query or fragment. Give the API's base URL, such as http://localhost:5080.");

    public static FeintlaneError TargetNotConfirmed(string host) => new(
        ErrorCodes.TargetNotConfirmed,
        $"The target '{host}' is not on this machine or a private network. Feintlane sends attack traffic: scan only systems you own or are allowed in writing to test, and confirm that with --i-own-this-target.");

    public static FeintlaneError RequestBudgetOutOfRange(int value, int minimum, int maximum) => new(
        ErrorCodes.RequestBudgetOutOfRange,
        string.Create(CultureInfo.InvariantCulture, $"The request budget {value} is outside {minimum} to {maximum}. Leave --budget out for the default, or give a number in that range."));

    public static FeintlaneError ConcurrencyOutOfRange(int value, int minimum, int maximum) => new(
        ErrorCodes.ConcurrencyOutOfRange,
        string.Create(CultureInfo.InvariantCulture, $"The number of requests at once, {value}, is outside {minimum} to {maximum}. Leave --concurrency out for the default, or give a number in that range."));

    public static FeintlaneError RequestTimeoutOutOfRange(TimeSpan value, TimeSpan minimum, TimeSpan maximum) => new(
        ErrorCodes.RequestTimeoutOutOfRange,
        string.Create(CultureInfo.InvariantCulture, $"The request timeout of {value.TotalSeconds} seconds is outside {minimum.TotalSeconds} to {maximum.TotalSeconds} seconds. Leave --timeout out for the default, or give a value in that range."));

    public static FeintlaneError HandlerFollowsRedirects() => new(
        ErrorCodes.HandlerFollowsRedirects,
        "The HTTP handler given to Feintlane followed a redirect. Feintlane must see every redirect, so that it never sends a request to a host you did not name: set AllowAutoRedirect to false on the handler.");

    public static FeintlaneError RequestOutOfScope() => new(
        ErrorCodes.RequestOutOfScope,
        "An attack built a request that would leave the target, and Feintlane refused to send it. This is a bug in Feintlane: please report it at https://github.com/feintlane/feintlane/issues with the attack id, without tokens or responses.");

    public static FeintlaneError FindingWithoutAnswer(string attackId) => new(
        ErrorCodes.FindingWithoutAnswer,
        $"Attack {attackId} reported a finding for a request the API never answered, and Feintlane refused it: a finding needs a response that proves it. This is a bug in Feintlane: please report it at https://github.com/feintlane/feintlane/issues with the attack id, without tokens or responses.");

    public static FeintlaneError DocumentDownloadTimedOut(string url, TimeSpan timeout) => new(
        ErrorCodes.DocumentDownloadTimedOut,
        string.Create(CultureInfo.InvariantCulture,
            $"The OpenAPI document at '{url}' did not arrive within {timeout.TotalSeconds} seconds. Check that the API is running and serves its document at the URL given with --spec, or save the document to a file and give its path."));

    public static FeintlaneError DocumentUnreachable(string url, string kind) => new(
        ErrorCodes.DocumentUnreachable,
        $"Feintlane could not reach the OpenAPI document at '{url}' ({kind}). Check that the API is running and that the URL given with --spec is right, or save the document to a file and give its path.");

    public static FeintlaneError TargetUnreachable(string target, int sent, int timedOut, int failed) => new(
        ErrorCodes.TargetUnreachable,
        string.Create(CultureInfo.InvariantCulture,
            $"No request to the target '{target}' got an answer: of {sent} sent, {timedOut} timed out and {failed} failed. Check that the API is running at the URL given with --target and that this machine can reach it; raise --timeout if it is slow."));

    public static FeintlaneError AdminIsOrdinaryUser(string admin, string user) => new(
        ErrorCodes.AdminIsOrdinaryUser,
        $"The admin '{admin}' and the identity '{user}' have the same credential. Feintlane looks for what an ordinary user can do that only an admin should, so the two must be different accounts: give --admin an admin's credential, and --auth or --identity an ordinary user's.");

    public static FeintlaneError PathPatternInvalid(string option, int position) => new(
        ErrorCodes.PathPatternInvalid,
        string.Create(CultureInfo.InvariantCulture,
            $"The {option} pattern {position} is not a path. Give a path as the OpenAPI document writes it, starting with '/', where '*' stands for anything, such as '/reports/*' or '/users/{{id}}/roles'."));

    public static FeintlaneError AdminOnlyWithoutAdmin() => new(
        ErrorCodes.AdminOnlyWithoutAdmin,
        "--admin-only names endpoints only an admin may call, but no admin is given, so they cannot be tested. Give one with --admin <name>=<credential>, or leave --admin-only out.");

    public static FeintlaneError PathPatternMatchesNothing(string option, string pattern) => new(
        ErrorCodes.PathPatternMatchesNothing,
        $"The {option} pattern '{pattern}' matches no endpoint in the OpenAPI document, so it would do nothing and what it was meant for would happen without a word. Write the path as the document does, without the base path of its server; '*' stands for anything.");
}
