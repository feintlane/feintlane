namespace Feintlane.Engine;

/// <summary>Where an identity's credential travels in a request.</summary>
internal enum CredentialLocation
{
    Header,
    Query,
    Cookie
}
