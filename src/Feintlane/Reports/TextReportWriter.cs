using System.Globalization;
using System.Text;

namespace Feintlane.Reports;

/// <summary>
/// Writes a report for people to read in a terminal or a CI log: the findings grouped by attack, the most severe first,
/// each with the command that proves it, then what the scan could not test and why, and what it could not reach.
/// </summary>
public sealed class TextReportWriter : IReportWriter
{
    // Most warnings are about the document, not the API; a few show the kind, all of them are in the JSON report.
    private const int WarningsShown = 5;

    // An attack that could not run on many endpoints is one line to fix, not a page to read; the JSON report lists them all.
    private const int EndpointsShown = 5;

    /// <inheritdoc/>
    public async Task WriteAsync(ScanResult result, Stream destination, CancellationToken cancellationToken)
    {
        ArgumentNullException.ThrowIfNull(result);
        ArgumentNullException.ThrowIfNull(destination);

        var text = Write(result);
        await destination.WriteAsync(Encoding.UTF8.GetBytes(text), cancellationToken).ConfigureAwait(false);
    }

    private static string Write(ScanResult result)
    {
        var report = new StringBuilder();
        if (!result.Succeeded)
        {
            report.AppendLine("Feintlane could not scan:");
            foreach (var error in result.Errors)
                report.Append("  ").AppendLine(error.ToString());

            return report.ToString();
        }

        var traffic = result.Traffic;
        report.AppendLine(Invariant($"Feintlane {ProductInfo.Version} scanned {result.ApiTitle} ({Count(result.EndpointCount, "endpoint")}) at {result.Target}."));
        report.AppendLine(Invariant($"Sent {traffic.Sent:N0} of {traffic.RequestBudget:N0} requests in {result.Duration.TotalSeconds:0.0} s."));

        foreach (var attack in result.Findings.GroupBy(finding => finding.AttackId))
        {
            var first = attack.First();
            report.AppendLine();
            report.Append(Invariant($"{first.Severity.ToString().ToUpperInvariant()}  {first.AttackId}  {first.Title}"));
            report.AppendLine(attack.Count() > 1 ? Invariant($"  ({Count(attack.Count(), "endpoint")})") : string.Empty);

            foreach (var finding in attack)
            {
                report.AppendLine(Invariant($"  {finding.Endpoint}, as {finding.Identity}"));
                report.Append("    ").AppendLine(finding.Evidence);
                report.Append("    ").AppendLine(finding.Proof.Curl);
                foreach (var variable in finding.Proof.Variables)
                    report.AppendLine(Invariant($"    Set {variable.Name} first: {variable.Description}"));

                if (!finding.Proof.CurlIsComplete)
                    report.AppendLine("    Put back the parts shown as **** before running it.");
            }
        }

        report.AppendLine();
        report.AppendLine(Summary(result.Findings));
        foreach (var line in NotTested(result.NotTested))
            report.AppendLine(line);

        foreach (var note in Notes(result))
            report.AppendLine(note);

        return report.ToString();
    }

    private static string Summary(IReadOnlyList<Finding> findings)
    {
        if (findings.Count == 0)
            return "No findings: no attack proved a hole.";

        var counts = findings
            .GroupBy(finding => finding.Severity)
            .OrderByDescending(group => group.Key)
            .Select(group => Invariant($"{group.Count()} {group.Key.ToString().ToLowerInvariant()}"));
        return Invariant($"{Count(findings.Count, "finding")}: {string.Join(", ", counts)}.");
    }

    /// <summary>The attacks that could not run, by reason, since one fix serves every attack a reason kept out.</summary>
    private static IEnumerable<string> NotTested(IReadOnlyList<UntestedAttack> notTested)
    {
        if (notTested.Count == 0)
            yield break;

        var endpoints = notTested.SelectMany(attack => attack.Endpoints).Distinct(StringComparer.Ordinal).Count();
        yield return string.Empty;
        yield return Invariant($"Not tested: some attacks could not run on {Count(endpoints, "endpoint")}, which may hide holes there.");
        foreach (var reason in notTested.GroupBy(attack => attack.Reason, StringComparer.Ordinal).OrderBy(reason => reason.Key, StringComparer.Ordinal))
        {
            var first = reason.First();
            yield return $"  {first.Why} {first.Fix}";
            foreach (var attack in reason)
            {
                var shown = string.Join(", ", attack.Endpoints.Take(EndpointsShown));
                var more = attack.Endpoints.Count > EndpointsShown ? Invariant($" and {attack.Endpoints.Count - EndpointsShown:N0} more") : string.Empty;
                yield return Invariant($"    {attack.AttackId} on {Count(attack.Endpoints.Count, "endpoint")}: {shown}{more}");
            }
        }

        yield return string.Empty;
    }

    private static IEnumerable<string> Notes(ScanResult result)
    {
        var traffic = result.Traffic;
        if (!result.Complete)
            yield return "The scan was cancelled: these are the findings proved before it stopped, and other endpoints may still have holes.";

        if (traffic.BudgetExhausted)
            yield return Invariant($"The request budget ran out: {Count(traffic.NotSentOverBudget, "request")} were not sent, so some endpoints were not fully attacked. Raise the budget to cover them.");

        if (traffic.TimedOut + traffic.Failed > 0)
            yield return Invariant($"{Count(traffic.TimedOut, "request")} timed out and {traffic.Failed:N0} failed without an answer; their endpoints may hide holes.");

        if (traffic.NotSentInSafeMode > 0)
            yield return Invariant($"{Count(traffic.NotSentInSafeMode, "request")} were not sent because they could change data (safe mode).");

        if (result.Warnings.Count > 0)
        {
            yield return Invariant($"The document reader skipped {Count(result.Warnings.Count, "part")} of the document:");
            foreach (var warning in result.Warnings.Take(WarningsShown))
                yield return $"  {warning}";

            if (result.Warnings.Count > WarningsShown)
                yield return Invariant($"  and {result.Warnings.Count - WarningsShown:N0} more; the JSON report lists them all.");
        }
    }

    private static string Count(int count, string noun) => Invariant($"{count:N0} {noun}{(count == 1 ? "" : "s")}");

    private static string Invariant(FormattableString text) => text.ToString(CultureInfo.InvariantCulture);
}
