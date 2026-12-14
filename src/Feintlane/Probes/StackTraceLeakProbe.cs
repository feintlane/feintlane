using System.Text;
using System.Text.RegularExpressions;
using Feintlane.Engine;
using Feintlane.Findings;
using Feintlane.Mapping;

namespace Feintlane.Probes;

/// <summary>
/// FA803: a response shows a stack trace, which tells an attacker the code's structure, its libraries and often its file
/// paths. Reads the sample answer first; when it shows none and the endpoint takes parameters, sends them one value
/// they do not expect.
/// </summary>
internal sealed partial class StackTraceLeakProbe : IProbe
{
    /// <summary>Not a number, a date, an id or a name in any list: a value a parser rejects.</summary>
    public const string MalformedValue = "feintlane-malformed";

    // Bodies are untrusted and up to a few MiB: every pattern gives up after this long instead of hanging the scan.
    private const int MatchTimeoutMilliseconds = 250;

    // Two frames make a trace; a single "at x" line can be prose.
    private const int MinimumFrames = 2;

    public AttackDescriptor Attack { get; } = new(
        "FA803", ApiRisk.SecurityMisconfiguration, Severity.Low, "An error response shows a stack trace.");

    public async Task<ProbeOutcome> ProbeAsync(ProbeContext context, ApiEndpoint endpoint, CancellationToken cancellationToken)
    {
        var caller = context.Caller(endpoint);
        var baseline = await context.BaselineAsync(endpoint, caller, cancellationToken).ConfigureAwait(false);
        if (Report(context, endpoint, baseline, caller) is { } finding)
            return ProbeOutcome.Found(finding);

        if (!endpoint.Parameters.Any(parameter => parameter.Location != ApiParameterLocation.Cookie))
            return ProbeOutcome.None;

        var malformed = await context.SendAsync(SampleRequestBuilder.For(endpoint, MalformedValue), caller, cancellationToken).ConfigureAwait(false);
        return Report(context, endpoint, malformed, caller) is { } malformedFinding ? ProbeOutcome.Found(malformedFinding) : ProbeOutcome.None;
    }

    private Finding? Report(ProbeContext context, ApiEndpoint endpoint, HttpExchange exchange, Identity caller) =>
        exchange.Outcome == ExchangeOutcome.Completed && Platform(exchange.ResponseBody.Span) is { } platform
            ? context.Report(Attack, endpoint, exchange, caller, $"The response ({exchange.StatusText()}) holds a {platform} stack trace.")
            : null;

    /// <summary>The platform whose stack trace the body holds, or <see langword="null"/>.</summary>
    internal static string? Platform(ReadOnlySpan<byte> body)
    {
        if (body.IsEmpty)
            return null;

        var text = Encoding.UTF8.GetString(body);
        try
        {
            // Java first: its frames name a .java file, and would also pass for .NET frames.
            if (Count(JavaFrame(), text) >= MinimumFrames)
                return "Java";
            if (Count(DotNetFrame(), text) >= MinimumFrames)
                return ".NET";
            if (PythonTraceback().IsMatch(text))
                return "Python";
            if (Count(NodeFrame(), text) >= MinimumFrames)
                return "Node.js";
            if (Count(PhpFrame(), text) >= MinimumFrames)
                return "PHP";
            if (Count(RubyFrame(), text) >= MinimumFrames)
                return "Ruby";
        }
        catch (RegexMatchTimeoutException)
        {
            // A body built to stall the patterns proves nothing; no finding is the safe answer.
        }

        return null;
    }

    private static int Count(Regex pattern, string text)
    {
        var count = 0;
        foreach (var _ in pattern.EnumerateMatches(text))
        {
            if (++count >= MinimumFrames)
                break;
        }

        return count;
    }

    // "   at Namespace.Type.Method(String id) in /src/File.cs:line 12"; the escaped form inside JSON strings counts too.
    [GeneratedRegex(@"(?:^|\\n|\n)[ \t]*at [\w.`<>$+\[\],]+\([^()\r\n]*\)", RegexOptions.None, MatchTimeoutMilliseconds)]
    private static partial Regex DotNetFrame();

    // "\tat com.example.Type.method(Type.java:42)"
    [GeneratedRegex(@"\bat [\w$.]+\([\w$]+\.(?:java|kt|scala):\d+\)", RegexOptions.None, MatchTimeoutMilliseconds)]
    private static partial Regex JavaFrame();

    // Followed by a frame: 'File "/app/main.py", line 12'
    [GeneratedRegex(@"Traceback \(most recent call last\):(?:\\n|\r?\n)\s*File ""[^""\r\n]+"", line \d+", RegexOptions.None, MatchTimeoutMilliseconds)]
    private static partial Regex PythonTraceback();

    // "    at handler (/app/src/index.js:12:5)"
    [GeneratedRegex(@"\bat (?:[^()\r\n]+ \()?[^()\r\n]+\.(?:js|mjs|cjs|ts):\d+:\d+\)?", RegexOptions.None, MatchTimeoutMilliseconds)]
    private static partial Regex NodeFrame();

    // "#0 /var/www/src/Controller.php(42): App\Controller->show()"
    [GeneratedRegex(@"#\d+ [^\r\n()]+\.php\(\d+\): ", RegexOptions.None, MatchTimeoutMilliseconds)]
    private static partial Regex PhpFrame();

    // "/app/controllers/orders_controller.rb:12:in `show'"
    [GeneratedRegex(@"[\w/.-]+\.rb:\d+:in [`']", RegexOptions.None, MatchTimeoutMilliseconds)]
    private static partial Regex RubyFrame();
}
