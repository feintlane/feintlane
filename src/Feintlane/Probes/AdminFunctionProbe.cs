using System.Text.Json;
using Feintlane.Engine;
using Feintlane.Findings;
using Feintlane.Mapping;

namespace Feintlane.Probes;

/// <summary>
/// FA501: an ordinary user calls an endpoint meant for admins and gets the admin's answer. Needs an admin and at least
/// one ordinary user; which endpoints are meant for admins is what <see cref="AdminEndpoints"/> says.
/// </summary>
/// <remarks>
/// A 2xx status alone proves nothing: an API may answer an ordinary user with their own data, or with an empty list
/// instead of a refusal. Only <c>GET</c> is tried: a method that changes data needs a proof that reads the change back.
/// </remarks>
internal sealed class AdminFunctionProbe : IProbe
{
    public AttackDescriptor Attack { get; } = new(
        "FA501", ApiRisk.BrokenFunctionLevelAuthorization, Severity.High, "An ordinary user can call an admin endpoint.");

    public async Task<ProbeOutcome> ProbeAsync(ProbeContext context, ApiEndpoint endpoint, CancellationToken cancellationToken)
    {
        if (endpoint.Method != "GET" || context.AdminEndpoints.Reason(endpoint) is not { } reason)
            return ProbeOutcome.None;

        if (context.Users.Count == 0)
            return ProbeOutcome.NotTested(UntestedReason.NeedsUser);

        if (context.Admin is not { } admin)
            return ProbeOutcome.NotTested(UntestedReason.NeedsAdmin);

        var request = await RequestAsync(context, endpoint, admin, cancellationToken).ConfigureAwait(false);

        // The admin's answer is what a user's is compared with; what anyone reads without signing in is not for admins.
        var expected = await ReadAsync(admin).ConfigureAwait(false);
        if (expected.Outcome != ExchangeOutcome.Completed)
            return ProbeOutcome.None;

        if (expected.RefusedCredentials())
            return ProbeOutcome.NotTested(UntestedReason.AdminRefused);

        if (!expected.IsWhole() || IsEmptyList(expected))
            return ProbeOutcome.NotTested(UntestedReason.NothingToCompare);

        var anonymous = await ReadAsync(Identity.Anonymous).ConfigureAwait(false);
        if (anonymous.Outcome != ExchangeOutcome.Completed || anonymous.Succeeded())
            return ProbeOutcome.None;

        var answers = await Task.WhenAll(context.Users.Select(ReadAsync)).ConfigureAwait(false);
        var index = Array.FindIndex(answers, answer => answer.IsSameAs(expected));
        if (index < 0)
            return ProbeOutcome.None;

        var user = context.Users[index];
        return ProbeOutcome.Found(context.Report(Attack, endpoint, answers[index], user,
            $"{endpoint} {reason}, so only an admin should call it, yet '{user.Name}', an ordinary user, got the same answer as the admin '{admin.Name}'. "
            + $"Without credentials the endpoint answered {anonymous.StatusText()}."));

        Task<HttpExchange> ReadAsync(Identity identity) => request is null
            ? context.BaselineAsync(endpoint, identity, cancellationToken)
            : context.SendAsync(request, identity, cancellationToken);
    }

    /// <summary>
    /// The request for an object that exists, with an id from the admin's list, or <see langword="null"/> when the
    /// endpoint's sample request has to do: its made-up id would often get the admin a 404, and the hole would be missed.
    /// </summary>
    private static async Task<ApiRequest?> RequestAsync(ProbeContext context, ApiEndpoint endpoint, Identity admin, CancellationToken cancellationToken)
    {
        if (ItemEndpoint.Of(context.Map, endpoint) is not { } item)
            return null;

        var list = await context.BaselineAsync(item.List, admin, cancellationToken).ConfigureAwait(false);
        return ListedIds.Read(list, item.Id.Name) is [var id, ..] ? item.Read(id) : null;
    }

    /// <summary>
    /// The answer is a list with nothing in it, such as <c>[]</c> or <c>{"items": [], "total": 0}</c>. An API that filters
    /// instead of refusing gives an ordinary user the same one.
    /// </summary>
    private static bool IsEmptyList(HttpExchange exchange)
    {
        try
        {
            using var document = JsonDocument.Parse(exchange.ResponseBody);
            var root = document.RootElement;
            if (root.ValueKind == JsonValueKind.Array)
                return root.GetArrayLength() == 0;

            return root.ValueKind == JsonValueKind.Object
                && root.EnumerateObject().Any(property => property.Value.ValueKind == JsonValueKind.Array)
                && root.EnumerateObject().All(property => property.Value.ValueKind switch
                {
                    JsonValueKind.Array => property.Value.GetArrayLength() == 0,
                    JsonValueKind.Object or JsonValueKind.String => false,
                    _ => true
                });
        }
        catch (JsonException)
        {
            return false;
        }
    }
}
