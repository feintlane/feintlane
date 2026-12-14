using Feintlane.Engine;
using Feintlane.Findings;
using Feintlane.Mapping;

namespace Feintlane.Probes;

/// <summary>
/// FA101: a user reads another user's object by its id. Needs two users who each have an object of their own, and reports
/// only when each of them reads the other's.
/// </summary>
/// <remarks>
/// The API says whose object is whose: an id is taken as a user's own when the list shows it to them and not to the other.
/// Both directions are needed because an account that may read everyone's objects, such as support, reads a customer's but
/// the customer does not read support's. An answer equal to the owner's is what proves the read; a status code alone does
/// not.
/// </remarks>
internal sealed class OtherUsersObjectProbe : IProbe
{
    public AttackDescriptor Attack { get; } = new(
        "FA101", ApiRisk.BrokenObjectLevelAuthorization, Severity.High, "A user can read another user's object.");

    public async Task<Finding?> ProbeAsync(ProbeContext context, ApiEndpoint endpoint, CancellationToken cancellationToken)
    {
        if (ItemEndpoint.Of(context.Map, endpoint) is not { } item)
            return null;

        var users = Users(context);
        for (var first = 0; first < users.Count; first++)
        {
            for (var second = first + 1; second < users.Count; second++)
            {
                var (one, other) = (users[first], users[second]);

                // Sequential: another pair is asked only when this one has no objects to compare.
                var lists = await Task.WhenAll(
                    context.BaselineAsync(item.List, one, cancellationToken),
                    context.BaselineAsync(item.List, other, cancellationToken)).ConfigureAwait(false);
                var ids = ListedIds.Read(lists[0], item.Id.Name);
                var otherIds = ListedIds.Read(lists[1], item.Id.Name);

                if (ids.Except(otherIds).FirstOrDefault() is { } own && otherIds.Except(ids).FirstOrDefault() is { } others)
                    return await CompareAsync(context, item, (one, own), (other, others), cancellationToken).ConfigureAwait(false);
            }
        }

        return null;
    }

    private async Task<Finding?> CompareAsync(
        ProbeContext context, ItemEndpoint item, (Identity User, string Id) one, (Identity User, string Id) other, CancellationToken cancellationToken)
    {
        // Each step runs only when the one before it left the hole possible: a correct API is sent two requests, not five.
        var read = await ReadAsync(one.Id, one.User).ConfigureAwait(false);
        if (!IsWhole(read))
            return null;

        var crossed = await ReadAsync(one.Id, other.User).ConfigureAwait(false);
        if (!IsSame(crossed, read))
            return null;

        // Two objects with one answer mean the endpoint ignores the id.
        var otherRead = await ReadAsync(other.Id, other.User).ConfigureAwait(false);
        if (!IsWhole(otherRead) || IsSame(otherRead, read))
            return null;

        if (!IsSame(await ReadAsync(other.Id, one.User).ConfigureAwait(false), otherRead))
            return null;

        // What anyone reads without signing in is public, or FA201's finding.
        var anonymous = await ReadAsync(one.Id, Identity.Anonymous).ConfigureAwait(false);
        if (anonymous.Outcome != ExchangeOutcome.Completed || anonymous.Succeeded())
            return null;

        return context.Report(Attack, item.Item, crossed, other.User,
            $"{item.List} lists this object for '{one.User.Name}' and not for '{other.User.Name}', yet '{other.User.Name}' got the same answer for it as '{one.User.Name}'. "
            + $"It works the other way too: '{one.User.Name}' read an object listed only for '{other.User.Name}'. Without credentials the endpoint answered {anonymous.StatusText()}.");

        Task<HttpExchange> ReadAsync(string id, Identity user) => context.SendAsync(item.Read(id), user, cancellationToken);
    }

    /// <summary>The identities that can stand for a signed-in user: an expired token is no user.</summary>
    private static List<Identity> Users(ProbeContext context)
    {
        var now = context.Time.GetUtcNow();
        return [.. context.Identities.Where(identity =>
            identity.Credential is not null && !(JsonWebToken.Read(identity) is { } token && JsonWebToken.IsExpired(token.Payload, now)))];
    }

    private static bool IsWhole(HttpExchange exchange) =>
        exchange.Succeeded() && !exchange.ResponseTruncated && !exchange.ResponseBody.IsEmpty;

    private static bool IsSame(HttpExchange exchange, HttpExchange expected) =>
        IsWhole(exchange) && exchange.StatusCode == expected.StatusCode && exchange.ResponseBody.Span.SequenceEqual(expected.ResponseBody.Span);
}
