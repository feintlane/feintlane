namespace Feintlane.Mapping;

/// <summary>How a security scheme carries its credential.</summary>
internal enum SecuritySchemeKind
{
    /// <summary>The document names a scheme it does not define.</summary>
    Unknown,

    /// <summary><c>Authorization: Bearer</c> with a token.</summary>
    Bearer,

    /// <summary><c>Authorization: Basic</c> with a user name and password.</summary>
    Basic,

    /// <summary>Another HTTP authentication scheme.</summary>
    OtherHttp,

    /// <summary>A key in a header, a query parameter or a cookie.</summary>
    ApiKey,

    /// <summary>An OAuth 2.0 access token, sent as a bearer token.</summary>
    OAuth2,

    /// <summary>An OpenID Connect token, sent as a bearer token.</summary>
    OpenIdConnect,

    /// <summary>A client certificate.</summary>
    MutualTls
}
