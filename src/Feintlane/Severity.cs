namespace Feintlane;

/// <summary>How much harm a finding lets an attacker do. Ordered from least to most severe.</summary>
public enum Severity
{
    /// <summary>Worth knowing; no harm on its own, such as a missing hardening header.</summary>
    Info = 0,

    /// <summary>Helps an attacker a little, such as a version number in an error page.</summary>
    Low = 1,

    /// <summary>Exposes data or behaviour that should be closed, but needs more to be abused.</summary>
    Medium = 2,

    /// <summary>Lets an attacker read or change data they must not, with little effort.</summary>
    High = 3,

    /// <summary>Lets an attacker take over accounts or the whole data set.</summary>
    Critical = 4
}
