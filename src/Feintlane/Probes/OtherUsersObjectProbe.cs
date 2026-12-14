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
/// them changing (<see cref="AnswerComparer"/>). Below a nested id, such as the issue in
/// <c>/projects/{projectId}/issues/{issueId}</c>, an object is a user's own when its parent is: a project two users share
/// says nothing about whose issue is whose.
/// </remarks>
internal sealed class OtherUsersObjectProbe : IProbe
{
    // Each level costs one list request per user; deeper paths are rare and would only add requests.
    private const int MaxLevels = 3;

    // The reasons a pair can stop for, in the order of the steps that give them.
    private static readonly List<UntestedReason> Steps = [UntestedReason.NoOwnObject, UntestedReason.ParentEmpty, UntestedReason.OwnerCannotRead];

    public AttackDescriptor Attack { get; } = new(
        "FA101", ApiRisk.BrokenObjectLevelAuthorization, Severity.High, "A user can read another user's object.");

    public async Task<ProbeOutcome> ProbeAsync(ProbeContext context, ApiEndpoint endpoint, CancellationToken cancellationToken)
    {
        // Reads an object by an id in its path, or the attack has nothing to swap.
        if (endpoint.Method != "GET" || !endpoint.Path.Contains('{', StringComparison.Ordinal))
            return ProbeOutcome.None;

        if (context.Shared.Match(endpoint) is not null)
            return ProbeOutcome.NotTested(UntestedReason.Shared);

        if (ItemEndpoint.Of(context.Map, endpoint, MaxLevels) is not { } item)
            return ProbeOutcome.NotTested(UntestedReason.NoList);

        var users = context.Users;
        if (users.Count < 2)
            return ProbeOutcome.NotTested(users.Count == 0 ? UntestedReason.NeedsUser : UntestedReason.NeedsSecondUser);

        // A pair that proves nothing about whose object is whose leaves the endpoint untested only when no other pair was
        // compared all the way; of the reasons, the one from the furthest step says most.
        var compared = false;
        UntestedReason? why = null;
        for (var first = 0; first < users.Count; first++)
        {
            for (var second = first + 1; second < users.Count; second++)
            {
                // Sequential: another pair is asked only when this one proved nothing; each pair's requests go through the
                // engine, so the scan's budget and cancellation bound them.
                var outcome = await PairAsync(context, item, users[first], users[second], cancellationToken).ConfigureAwait(false);
                if (outcome.Finding is not null)
                    return outcome;

                if (outcome.Untested is not { } reason)
                    compared = true;
                else if (why is null || Steps.IndexOf(reason) > Steps.IndexOf(why))
                    why = reason;
            }
        }

        return compared || why is null ? ProbeOutcome.None : ProbeOutcome.NotTested(why);
    }

    private async Task<ProbeOutcome> PairAsync(ProbeContext context, ItemEndpoint item, Identity one, Identity other, CancellationToken cancellationToken)
    {
        var top = item.Levels[0];
        var lists = await Task.WhenAll(
            context.BaselineAsync(top.List, one, cancellationToken),
            context.BaselineAsync(top.List, other, cancellationToken)).ConfigureAwait(false);
        var ids = ListedIds.Read(lists[0], top.Id.Name);
        var otherIds = ListedIds.Read(lists[1], top.Id.Name);
        if (ids.Except(otherIds).FirstOrDefault() is not { } own || otherIds.Except(ids).FirstOrDefault() is not { } others)
            return ProbeOutcome.NotTested(UntestedReason.NoOwnObject);

        // A pair that includes an account allowed to read everyone's objects, such as support, proves nothing; the next
        // pair may.
        if (await DescendAsync(context, item, one, own, cancellationToken).ConfigureAwait(false) is not { } path
            || await DescendAsync(context, item, other, others, cancellationToken).ConfigureAwait(false) is not { } otherPath)
        {
            return ProbeOutcome.NotTested(UntestedReason.ParentEmpty);
        }

        return await CompareAsync(context, item, (one, path), (other, otherPath), cancellationToken).ConfigureAwait(false);
    }

    /// <summary>
    /// The ids of one of <paramref name="user"/>'s objects, one for each level, starting at <paramref name="first"/>: below it,
    /// the first object each list shows the user. Null when a list shows none.
    /// </summary>
    private static async Task<IReadOnlyList<string>?> DescendAsync(
        ProbeContext context, ItemEndpoint item, Identity user, string first, CancellationToken cancellationToken)
    {
        var ids = new List<string> { first };

        // Sequential: each list needs the id chosen from the list above it.
        for (var level = 1; level < item.Levels.Count; level++)
        {
            var list = await context.ReadOnceAsync(item.ListRequest(level, ids), user, cancellationToken).ConfigureAwait(false);
            if (ListedIds.Read(list, item.Levels[level].Id.Name) is not [var id, ..])
                return null;

            ids.Add(id);
        }

        return ids;
    }

    private async Task<ProbeOutcome> CompareAsync(
        ProbeContext context, ItemEndpoint item, (Identity User, IReadOnlyList<string> Id) one, (Identity User, IReadOnlyList<string> Id) other,
        CancellationToken cancellationToken)
    {
        // Each step runs only when the one before it left the hole possible: a correct API is sent two requests, not five.
        var read = await ReadAsync(one.Id, one.User).ConfigureAwait(false);
        if (!read.IsWhole())
            return OwnerCannotRead(read);

        var crossed = await ReadAsync(one.Id, other.User).ConfigureAwait(false);
        if (await ChangedFieldsAsync(crossed, read, one) is not { } changed)
            return ProbeOutcome.None;

        var otherRead = await ReadAsync(other.Id, other.User).ConfigureAwait(false);
        if (!otherRead.IsWhole())
            return OwnerCannotRead(otherRead);

        var crossedBack = await ReadAsync(other.Id, one.User).ConfigureAwait(false);
        if (await ChangedFieldsAsync(crossedBack, otherRead, other) is not { } otherChanged)
            return ProbeOutcome.None;

        // Two objects whose answers differ in nothing but their ids and the fields that change anyway, such as an endpoint
        // that ignores the id or one that only repeats it, show nobody's data.
        var leftOutFields = changed.Union(otherChanged).ToHashSet(StringComparer.Ordinal);
        if (AnswerComparer.Same(read, otherRead, leftOutFields, one.Id, other.Id))
            return ProbeOutcome.None;

        // What anyone reads without signing in is public, or FA201's finding.
        var anonymous = await ReadAsync(one.Id, Identity.Anonymous).ConfigureAwait(false);
        if (anonymous.Outcome != ExchangeOutcome.Completed || anonymous.Succeeded())
            return ProbeOutcome.None;

        var leftOut = leftOutFields.Count == 0
            ? string.Empty
            : $" Left out of the comparison, because they changed between two reads by the object's owner: {string.Join(", ", leftOutFields.Order(StringComparer.Ordinal))}.";
        var (whose, others) = item.Levels.Count == 1
            ? ("this object", "an object listed")
            : ("the parent of this object", "an object whose parent is listed");
        return ProbeOutcome.Found(context.Report(Attack, item.Item, crossed, other.User,
            $"{item.Levels[0].List} lists {whose} for '{one.User.Name}' and not for '{other.User.Name}', yet '{other.User.Name}' got the same answer for it as '{one.User.Name}'. "
            + $"It works the other way too: '{one.User.Name}' read {others} only for '{other.User.Name}'. Without credentials the endpoint answered {anonymous.StatusText()}."
            + leftOut));

        // An answer that never came is noted by the runner; one that came and was not the object is the owner's problem.
        static ProbeOutcome OwnerCannotRead(HttpExchange read) =>
            read.Outcome == ExchangeOutcome.Completed ? ProbeOutcome.NotTested(UntestedReason.OwnerCannotRead) : ProbeOutcome.None;

        // The fields left out to see that a user got the owner's answer: none when the answers are equal byte for byte, those
        // the owner's second read showed changing when they are not, or null when the user's answer is not the owner's.
        async Task<IReadOnlySet<string>?> ChangedFieldsAsync(HttpExchange answer, HttpExchange owners, (Identity User, IReadOnlyList<string> Id) owner)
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

        Task<HttpExchange> ReadAsync(IReadOnlyList<string> ids, Identity user) => context.SendAsync(item.Read(ids), user, cancellationToken);
    }
}
