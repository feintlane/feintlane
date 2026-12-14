using Feintlane.Engine;

namespace Feintlane.Tests.Engine;

public sealed class IdentityParserTests
{
    private readonly string secret = Guid.NewGuid().ToString("N");

    [Fact]
    public void Auth_gives_one_identity_named_default_after_the_anonymous_one()
    {
        var identities = IdentityParser.Parse($"Bearer {secret}", []);

        Assert.Collection(identities,
            identity => Assert.Same(Identity.Anonymous, identity),
            identity => Assert.Equal(IdentityParser.DefaultName, identity.Name));
    }

    [Theory]
    [InlineData("Bearer {0}", "Header", "Authorization", "Bearer {0}")]
    [InlineData("{0}", "Header", "Authorization", "Bearer {0}")]
    [InlineData("Basic {0}", "Header", "Authorization", "Basic {0}")]
    [InlineData("header:X-Api-Key={0}", "Header", "X-Api-Key", "{0}")]
    [InlineData("query:api_key={0}", "Query", "api_key", "{0}")]
    [InlineData("cookie:session={0}", "Cookie", "session", "{0}")]
    public void A_credential_is_read_in_every_form_it_may_be_given(string given, string location, string name, string value)
    {
        var identity = IdentityParser.Parse(null, [$"alice={string.Format(given, secret)}"])[1];

        Assert.Equal("alice", identity.Name);
        Assert.Equal(Enum.Parse<CredentialLocation>(location), identity.Credential!.Location);
        Assert.Equal(name, identity.Credential.Name);
        Assert.Equal(string.Format(value, secret), identity.Credential.Value.Reveal());
    }

    [Theory]
    [InlineData("")]
    [InlineData("Bearer ")]
    [InlineData("Bearer {0} extra")]
    [InlineData("header:={0}")]
    [InlineData("header:X-Key=")]
    [InlineData("query:api key={0}")]
    [InlineData("cookie:{0}")]
    public void A_malformed_credential_is_refused_without_showing_it(string given)
    {
        var error = Assert.Throws<FeintlaneException>(() => IdentityParser.Parse(null, [$"alice={string.Format(given, secret)}"])).Error;

        Assert.Equal(ErrorCodes.IdentityMalformed, error.Code);
        Assert.Contains("alice", error.Message, StringComparison.Ordinal);
        Assert.DoesNotContain(secret, error.Message, StringComparison.Ordinal);
    }

    [Theory]
    [InlineData("{0}")]
    [InlineData("=Bearer {0}")]
    [InlineData("anonymous=Bearer {0}")]
    [InlineData("two words=Bearer {0}")]
    [InlineData("a-name-that-is-longer-than-32-chars=Bearer {0}")]
    public void An_identity_without_a_usable_name_is_refused_without_showing_its_credential(string given)
    {
        var error = Assert.Throws<FeintlaneException>(() => IdentityParser.Parse(null, [string.Format(given, secret)])).Error;

        Assert.Equal(ErrorCodes.IdentityNameInvalid, error.Code);
        Assert.Contains("identity 1", error.Message, StringComparison.Ordinal);
        Assert.DoesNotContain(secret, error.Message, StringComparison.Ordinal);
    }

    [Theory]
    [InlineData(null, "alice=x", "Alice=y")]
    [InlineData("Bearer x", "default=y", null)]
    public void An_identity_name_given_twice_is_refused(string? auth, string first, string? second)
    {
        string[] identities = second is null ? [first] : [first, second];

        Assert.Equal(ErrorCodes.IdentityNameRepeated, Assert.Throws<FeintlaneException>(() => IdentityParser.Parse(auth, identities)).Error.Code);
    }

    [Fact]
    public void The_admin_comes_last_and_is_the_only_one_marked_as_one()
    {
        var identities = IdentityParser.Parse($"Bearer {secret}", ["bob=x"], "root=y");

        Assert.Equal(["anonymous", "default", "bob", "root"], identities.Select(identity => identity.Name));
        Assert.Equal("root", Assert.Single(identities, identity => identity.IsAdmin).Name);
    }

    [Theory]
    [InlineData("bob=y", ErrorCodes.IdentityNameRepeated)]
    [InlineData("Bearer y", ErrorCodes.IdentityNameInvalid)]
    [InlineData("root=Bearer {0}", ErrorCodes.AdminIsOrdinaryUser)]
    [InlineData("root={0}", ErrorCodes.AdminIsOrdinaryUser)]
    public void An_admin_that_is_not_an_account_of_its_own_is_refused(string admin, string code)
    {
        var error = Assert.Throws<FeintlaneException>(() => IdentityParser.Parse(null, ["bob=x", $"alice=Bearer {secret}"], string.Format(admin, secret))).Error;

        Assert.Equal(code, error.Code);
        Assert.DoesNotContain(secret, error.Message, StringComparison.Ordinal);
    }

    [Fact]
    public void An_identity_never_prints_its_credential()
    {
        var identity = IdentityParser.Parse($"Bearer {secret}", [])[1];

        Assert.DoesNotContain(secret, identity.ToString(), StringComparison.Ordinal);
        Assert.Contains(Secret.Mask, identity.ToString(), StringComparison.Ordinal);
    }
}
