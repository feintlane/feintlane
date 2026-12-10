namespace Feintlane.Engine;

/// <summary>Someone the scan acts as: a test user with a credential, or <see cref="Anonymous"/> with none.</summary>
internal sealed record Identity(string Name, Credential? Credential)
{
    public const string AnonymousName = "anonymous";

    public static Identity Anonymous { get; } = new(AnonymousName, null);
}
