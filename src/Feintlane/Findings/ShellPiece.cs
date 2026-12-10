namespace Feintlane.Findings;

/// <summary>Part of a shell word: text written as it is, or a variable the shell fills in.</summary>
internal readonly record struct ShellPiece(string Text, bool IsVariable);
