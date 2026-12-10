namespace Feintlane.Tests.Engine;

/// <summary>A request as <see cref="TargetApi"/> received it.</summary>
public sealed record RecordedRequest(string Method, string Host, string Target, IReadOnlyDictionary<string, string> Headers, string Body);
