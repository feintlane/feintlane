using Feintlane.Tests.Samples;

namespace Feintlane.Tests.Scanning;

public sealed class NotTestedTests(VulnApiHost api) : IClassFixture<VulnApiHost>
{
    [Fact]
    public async Task A_scan_of_the_sample_api_says_what_it_could_not_test_as_the_expected_file_says()
    {
        var result = await SampleApiTarget.ScanAsync(api, SampleApiTarget.Options(api));
        var generated = ExpectedUntested.Generate(result.NotTested);

        if (Environment.GetEnvironmentVariable("FEINTLANE_WRITE_EXPECTED") == "1")
            File.WriteAllText(ExpectedUntested.Path, generated);

        Assert.Equal(File.ReadAllText(ExpectedUntested.Path).ReplaceLineEndings("\n"), generated);
    }

    [Theory]
    [InlineData("no-list", "FA101", "GET /receipts/{id}", "GET /claims/{id}")]
    [InlineData("no-own-object", "FA101", "GET /recipes/{id}", "GET /parcels/{id}")]
    [InlineData("parent-empty", "FA101", "GET /folders/{folderId}/drafts/{draftId}", "GET /folders/{folderId}/notes/{noteId}")]
    [InlineData("owner-cannot-read", "FA101", "GET /vouchers/{id}", "GET /parcels/{id}")]
    [InlineData("shared", "FA101", "GET /articles/{id}", "GET /letters/{id}")]
    [InlineData("user-refused", "FA202", "GET /operations/audit-log", "GET /profile")]
    [InlineData("nothing-to-compare", "FA501", "GET /admin/alerts", "GET /admin/users")]
    [InlineData("safe-mode", "FA201", "POST /feedback", "GET /invoices")]
    public async Task Each_reason_the_sample_api_gives_is_named_on_its_endpoint_and_not_on_one_the_attack_could_test(
        string reason, string attack, string untested, string tested)
    {
        var result = await SampleApiTarget.ScanAsync(api, SampleApiTarget.Options(api));

        Assert.Contains(untested, Endpoints(result, attack, reason));
        Assert.DoesNotContain(result.NotTested, entry => entry.AttackId == attack && entry.Endpoints.Contains(tested));
    }

    [Fact]
    public async Task Every_marked_hole_is_tested_by_its_attack()
    {
        var result = await SampleApiTarget.ScanAsync(api, SampleApiTarget.Options(api));

        var untested = ExpectedFindings.Markers().Where(marker => marker.IsHole)
            .Where(marker => result.NotTested.Any(entry => entry.AttackId == marker.Attack && entry.Endpoints.Contains(marker.Endpoint)));
        Assert.Empty(untested);
    }

    [Fact]
    public async Task With_one_user_the_attack_on_another_users_object_says_it_needs_a_second_and_with_two_it_does_not()
    {
        var one = await SampleApiTarget.ScanAsync(api, SampleApiTarget.Options(api) with { Identities = [] });
        var two = await SampleApiTarget.ScanAsync(api, SampleApiTarget.Options(api));

        Assert.Contains("GET /claims/{id}", Endpoints(one, "FA101", "needs-second-user"));
        Assert.DoesNotContain(one.Findings, finding => finding.AttackId == "FA101");
        Assert.Empty(Endpoints(two, "FA101", "needs-second-user"));
    }

    [Fact]
    public async Task A_user_without_objects_next_to_two_who_have_them_leaves_the_endpoint_tested()
    {
        var options = SampleApiTarget.Options(api);
        var withCarol = options with { Identities = [.. options.Identities, $"carol=Bearer {api.Token("carol", TimeSpan.FromHours(1))}"] };

        var result = await SampleApiTarget.ScanAsync(api, withCarol);

        // Alice and bob were compared all the way; that carol owns nothing to compare does not undo it.
        Assert.DoesNotContain(result.NotTested, entry => entry.AttackId == "FA101" && entry.Endpoints.Contains("GET /parcels/{id}"));
        Assert.Contains("GET /recipes/{id}", Endpoints(result, "FA101", "no-own-object"));
    }

    [Fact]
    public async Task Without_any_user_the_attacks_that_act_as_one_say_so()
    {
        var result = await SampleApiTarget.ScanAsync(api, SampleApiTarget.Options(api) with { Auth = null, Identities = [], Admin = null, AdminOnly = [] });

        Assert.Contains("GET /claims/{id}", Endpoints(result, "FA101", "needs-user"));
        Assert.Contains("GET /profile", Endpoints(result, "FA202", "needs-user"));
        Assert.Contains("GET /profile", Endpoints(result, "FA204", "needs-user"));
        Assert.Contains("GET /admin/users", Endpoints(result, "FA501", "needs-user"));
        Assert.DoesNotContain("GET /wish-lists/{id}", Endpoints(result, "FA202", "needs-user"));
    }

    [Fact]
    public async Task Without_an_admin_the_admin_attack_says_it_needs_one_and_with_one_it_does_not()
    {
        var without = await SampleApiTarget.ScanAsync(api, SampleApiTarget.Options(api) with { Admin = null, AdminOnly = [] });
        var with = await SampleApiTarget.ScanAsync(api, SampleApiTarget.Options(api));

        Assert.Contains("GET /admin/users", Endpoints(without, "FA501", "needs-admin"));
        Assert.DoesNotContain(without.NotTested, entry => entry.Reason == "needs-admin" && entry.Endpoints.Contains("GET /claims/{id}"));
        Assert.Empty(Endpoints(with, "FA501", "needs-admin"));
    }

    [Fact]
    public async Task An_admin_token_the_api_refuses_is_named_and_the_admins_own_token_is_not()
    {
        // Made up when the test runs: the API never signed it.
        var wrong = SampleApiTarget.Options(api) with { Admin = $"admin=Bearer {Guid.NewGuid():N}" };

        var refused = await SampleApiTarget.ScanAsync(api, wrong);
        var accepted = await SampleApiTarget.ScanAsync(api, SampleApiTarget.Options(api));

        Assert.Contains("GET /admin/users", Endpoints(refused, "FA501", "admin-refused"));
        Assert.DoesNotContain(refused.Findings, finding => finding.AttackId == "FA501");
        Assert.Empty(Endpoints(accepted, "FA501", "admin-refused"));
    }

    [Fact]
    public async Task Without_an_expired_token_the_expiry_attack_says_it_needs_one_and_with_one_it_does_not()
    {
        var options = SampleApiTarget.Options(api);
        var without = await SampleApiTarget.ScanAsync(api, options with { Identities = [.. options.Identities.Where(identity => !identity.StartsWith("expired=", StringComparison.Ordinal))] });
        var with = await SampleApiTarget.ScanAsync(api, options);

        Assert.Contains("GET /profile", Endpoints(without, "FA203", "needs-expired-token"));
        Assert.DoesNotContain("GET /wish-lists/{id}", Endpoints(without, "FA203", "needs-expired-token"));
        Assert.Empty(Endpoints(with, "FA203", "needs-expired-token"));
    }

    [Fact]
    public async Task Without_the_shared_option_nothing_is_named_shared_and_the_endpoint_is_attacked()
    {
        var without = await SampleApiTarget.ScanAsync(api, SampleApiTarget.Options(api) with { Shared = [] });

        Assert.DoesNotContain(without.NotTested, entry => entry.Reason == "shared");
        Assert.Contains(without.Findings, finding => finding is { AttackId: "FA101", Endpoint: "GET /articles/{id}" });
    }

    [Fact]
    public async Task A_budget_that_runs_out_names_the_attacks_it_kept_from_endpoints_and_one_that_does_not_names_none()
    {
        var small = await SampleApiTarget.ScanAsync(api, SampleApiTarget.Options(api) with { RequestBudget = 20 });
        var enough = await SampleApiTarget.ScanAsync(api, SampleApiTarget.Options(api));

        Assert.Contains(small.NotTested, entry => entry.Reason == "over-budget");
        Assert.DoesNotContain(enough.NotTested, entry => entry.Reason == "over-budget");
    }

    [Fact]
    public async Task In_full_mode_the_endpoint_that_changes_data_is_attacked_and_not_named()
    {
        var result = await SampleApiTarget.ScanAsync(api, SampleApiTarget.Options(api) with { Mode = SafetyMode.Full });

        Assert.DoesNotContain(result.NotTested, entry => entry.Reason == "safe-mode");
        Assert.DoesNotContain(result.NotTested, entry => entry.Endpoints.Contains("POST /feedback"));
    }

    [Fact]
    public async Task A_path_whose_requests_fail_is_named_for_the_attacks_it_kept_out_and_no_other_path_is()
    {
        using var handler = new FailingPathHandler(api.CreateHandler(), "/surveys");

        var result = await SampleApiTarget.ScanAsync(api, SampleApiTarget.Options(api), handler);

        var failed = result.NotTested.Where(entry => entry.Reason == "failed").ToList();
        Assert.Contains(failed, entry => entry.AttackId == "FA201" && entry.Endpoints.Contains("GET /surveys"));

        // The lists that say whose survey is whose never came: that, not an empty list, is why the item was not attacked.
        Assert.Contains("GET /surveys/{id}", Endpoints(result, "FA101", "failed"));
        Assert.DoesNotContain("GET /surveys/{id}", Endpoints(result, "FA101", "no-own-object"));
        Assert.All(failed, entry => Assert.All(entry.Endpoints, endpoint => Assert.StartsWith("GET /surveys", endpoint, StringComparison.Ordinal)));
    }

    [Fact]
    public async Task A_cancelled_scan_names_nothing_as_untested()
    {
        using var cancellation = new CancellationTokenSource();
        using var counter = new CountingHandler(api.CreateHandler(), cancelAfter: 12, cancellation);

        var cancelled = await Assert.ThrowsAsync<ScanCanceledException>(
            () => SampleApiTarget.ScanAsync(api, SampleApiTarget.Options(api), counter, cancellation.Token));

        Assert.Empty(cancelled.PartialResult.NotTested);
    }

    private static IReadOnlyList<string> Endpoints(ScanResult result, string attack, string reason) =>
        result.NotTested.FirstOrDefault(entry => entry.AttackId == attack && entry.Reason == reason)?.Endpoints ?? [];
}
