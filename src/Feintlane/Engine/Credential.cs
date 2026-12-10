namespace Feintlane.Engine;

/// <summary>A credential: the header, query parameter or cookie <paramref name="Name"/> carries <paramref name="Value"/>.</summary>
internal sealed record Credential(CredentialLocation Location, string Name, Secret Value);
