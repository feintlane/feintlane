using System.CommandLine;
using System.Globalization;

namespace Feintlane.Cli;

/// <summary>
/// The command line's mistakes, told without the values typed. A credential typed without quotes splits into pieces the
/// parser does not know, and its own messages would print them, into a terminal or a CI log.
/// </summary>
internal static class ParseErrors
{
    public static IEnumerable<string> Describe(ParseResult parsed, IReadOnlyList<string> args)
    {
        var unmatched = Positions(parsed.UnmatchedTokens, args);
        foreach (var position in unmatched)
            yield return CliErrorCatalog.ArgumentNotRecognized(position).ToString();

        foreach (var error in parsed.Errors.Where(error => !parsed.UnmatchedTokens.Any(token => error.Message.Contains($"'{token}'", StringComparison.Ordinal))))
            yield return Masked(error.Message, args);
    }

    /// <summary>The 1-based position of each unmatched token, each argument counted once.</summary>
    private static List<int> Positions(IReadOnlyList<string> tokens, IReadOnlyList<string> args)
    {
        var used = new bool[args.Count];
        var positions = new List<int>();
        foreach (var token in tokens)
        {
            for (var index = 0; index < args.Count; index++)
            {
                if (!used[index] && args[index] == token)
                {
                    used[index] = true;
                    positions.Add(index + 1);
                    break;
                }
            }
        }

        return positions;
    }

    // A value this long is masked wherever it appears; a shorter one only where the parser quotes it, since "x" or
    // "full" also occur inside the parser's own words.
    private const int MaskAnywhereLength = 8;

    /// <summary>The message with every value typed on the command line replaced by its position; option names stay.</summary>
    private static string Masked(string message, IReadOnlyList<string> args)
    {
        // Longest first, so a value inside a longer one does not leave the rest of it behind.
        foreach (var (value, index) in args.Select((value, index) => (value, index)).OrderByDescending(entry => entry.value.Length))
        {
            if (value.Length == 0 || value.StartsWith('-'))
                continue;

            var position = string.Create(CultureInfo.InvariantCulture, $"(argument {index + 1})");
            message = value.Length >= MaskAnywhereLength
                ? message.Replace(value, position, StringComparison.Ordinal)
                : message.Replace($"'{value}'", $"'{position}'", StringComparison.Ordinal);
        }

        return message;
    }
}
