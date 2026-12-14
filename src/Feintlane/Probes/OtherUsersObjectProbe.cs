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
/// not. Fields that change on every read are left out of that comparison only after the owner's own second read showed
/// them changing (<see cref="AnswerComparer"/>).
/// </remarks>
internal sealed class OtherUsersObjectProbe : IProbe
{
    public AttackDescriptor Attack { get; } = new(
        "FA101", ApiRisk.BrokenObjectLevelAuthorization, Severity.High, "A user can read another user's object.");

    public async Task<Finding?> ProbeAsync(ProbeContext context, ApiEndpoint endpoint, CancellationToken cancellationToken)
    {
        if (ItemEndpoint.Of(context.Map, endpoint) is not { } item)
            return null;

        var users = context.Users;
        for (var first = 0; first < users.Count; first++)
        {
            for (var second = first + 1; second < users.Count; second++)
            {
                var (one, other) = (users[first], users[second]);

                // Sequential: another pair is asked only when this one proved nothing; each pair's requests go through the
                // engine, so the scan's budget and cancellation bound them.
                var lists = await Task.WhenAll(
                    context.BaselineAsync(item.List, one, cancellationToken),
                    context.BaselineAsync(item.List, other, cancellationToken)).ConfigureAwait(false);
                var ids = ListedIds.Read(lists[0], item.Id.Name);
                var otherIds = ListedIds.Read(lists[1], item.Id.Name);

                // A pair that includes an account allowed to read everyone's objects, such as support, proves nothing; the
                // next pair may.
                if (ids.Except(otherIds).FirstOrDefault() is { } own && otherIds.Except(ids).FirstOrDefault() is { } others
                    && await CompareAsync(context, item, (one, own), (other, others), cancellationToken).ConfigureAwait(false) is { } finding)
                {
                    return finding;
                }
            }
        }

        return null;
    }

    private async Task<Finding?> CompareAsync(
        ProbeContext context, ItemEndpoint item, (Identity User, string Id) one, (Identity User, string Id) other, CancellationToken cancellationToken)
    {
        // Each step runs only when the one before it left the hole possible: a correct API is sent two requests, not five.
        var read = await ReadAsync(one.Id, one.User).ConfigureAwait(false);
        if (!read.IsWhole())
            return null;

        var crossed = await ReadAsync(one.Id, other.User).ConfigureAwait(false);
        if (await ChangedFieldsAsync(crossed, read, one) is not { } changed)
            return null;

        var otherRead = await ReadAsync(other.Id, other.User).ConfigureAwait(false);
        if (!otherRead.IsWhole())
            return null;

        var crossedBack = await ReadAsync(other.Id, one.User).ConfigureAwait(false);
        if (await ChangedFieldsAsync(crossedBack, otherRead, other) is not { } otherChanged)
            return null;

        // Two objects whose answers differ in nothing but their ids and the fields that change anyway, such as an endpoint
        // that ignores the id or one that only repeats it, show nobody's data.
        var leftOutFields = changed.Union(otherChanged).ToHashSet(StringComparer.Ordinal);
        if (AnswerComparer.Same(read, otherRead, leftOutFields, one.Id, other.Id))
            return null;

        // What anyone reads without signing in is public, or FA201's finding.
        var anonymous = await ReadAsync(one.Id, Identity.Anonymous).ConfigureAwait(false);
        if (anonymous.Outcome != ExchangeOutcome.Completed || anonymous.Succeeded())
            return null;

        var leftOut = leftOutFields.Count == 0
            ? string.Empty
            : $" Left out of the comparison, because they changed between two reads by the object's owner: {string.Join(", ", leftOutFields.Order(StringComparer.Ordinal))}.";
        return context.Report(Attack, item.Item, crossed, other.User,
            $"{item.List} lists this object for '{one.User.Name}' and not for '{other.User.Name}', yet '{other.User.Name}' got the same answer for it as '{one.User.Name}'. "
            + $"It works the other way too: '{one.User.Name}' read an object listed only for '{other.User.Name}'. Without credentials the endpoint answered {anonymous.StatusText()}."
            + leftOut);

        // The fields left out to see that a user got the owner's answer: none when the answers are equal byte for byte, those
        // the owner's second read showed changing when they are not, or null when the user's answer is not the owner's.
        async Task<IReadOnlySet<string>?> ChangedFieldsAsync(HttpExchange answer, HttpExchange owners, (Identity User, string Id) owner)
        {
            if (AnswerComparer.Same(answer, owners))
                return new HashSet<string>();

            // Only an answer that could be the owner's is worth a second read: a refusal or another status is not.
            if (!answer.IsWhole() || answer.StatusCode != owners.StatusCode)
                return null;

            var again = await ReadAsync(owner.Id, owner.User).ConfigureAwait(false);
            if (AnswerComparer.ChangedFields(owners, again) is not { Count: > 0 } fields)
                return null;

            return AnswerComparer.Same(answer, owners, fields) ? fields : null;
        }

        Task<HttpExchange> ReadAsync(string id, Identity user) => context.SendAsync(item.Read(id), user, cancellationToken);
    }
}
