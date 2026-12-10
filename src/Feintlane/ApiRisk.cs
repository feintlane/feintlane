namespace Feintlane;

/// <summary>
/// The OWASP API Security Top 10 (2023) category a finding belongs to. Every attack Feintlane runs maps to one of them,
/// so a report can be read against the list a security team already knows.
/// </summary>
public enum ApiRisk
{
    /// <summary>API1:2023 Broken Object Level Authorization: one user reaches another user's object by its id.</summary>
    BrokenObjectLevelAuthorization = 1,

    /// <summary>API2:2023 Broken Authentication: a request gets in without valid credentials.</summary>
    BrokenAuthentication = 2,

    /// <summary>API3:2023 Broken Object Property Level Authorization: mass assignment and excessive data exposure.</summary>
    BrokenObjectPropertyLevelAuthorization = 3,

    /// <summary>API4:2023 Unrestricted Resource Consumption: no limit on size, count or rate.</summary>
    UnrestrictedResourceConsumption = 4,

    /// <summary>API5:2023 Broken Function Level Authorization: a user reaches a function meant for another role.</summary>
    BrokenFunctionLevelAuthorization = 5,

    /// <summary>API6:2023 Unrestricted Access to Sensitive Business Flows.</summary>
    UnrestrictedAccessToSensitiveBusinessFlows = 6,

    /// <summary>API7:2023 Server Side Request Forgery.</summary>
    ServerSideRequestForgery = 7,

    /// <summary>API8:2023 Security Misconfiguration.</summary>
    SecurityMisconfiguration = 8,

    /// <summary>API9:2023 Improper Inventory Management: undocumented, old or forgotten endpoints.</summary>
    ImproperInventoryManagement = 9,

    /// <summary>API10:2023 Unsafe Consumption of APIs.</summary>
    UnsafeConsumptionOfApis = 10
}
