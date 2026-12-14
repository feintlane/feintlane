namespace Feintlane.Engine;

/// <summary>
/// Someone the scan acts as: a test user with a credential, or <see cref="Anonymous"/> with none. An admin is told apart
/// because what is a hole for an ordinary user is an admin's job.
/// </summary>
internal sealed record Identity(string Name, Credential? Credential, bool IsAdmin = false)
{
    public const string AnonymousName = "anonymous";

    public static Identity Anonymous { get; } = new(AnonymousName, null);
}
