using System.Globalization;

namespace VulnApi;

/// <summary>What the sample's users own: two items each for two customers, one for the support account.</summary>
internal static class OwnedItems
{
    private static readonly OwnedItem[] All =
    [
        new(101, SampleUsers.Alice, "Written by alice, to the bank."),
        new(102, SampleUsers.Alice, "Written by alice, to the doctor."),
        new(201, SampleUsers.Bob, "Written by bob, to the landlord."),
        new(202, SampleUsers.Bob, "Written by bob, to the employer."),
        new(301, SampleUsers.Support, "Written by support, to the team.")
    ];

    public static IReadOnlyList<OwnedItem> Everyones => All;

    public static IEnumerable<OwnedItem> Of(string? owner) => All.Where(item => item.Owner == owner);

    public static OwnedItem? Find(string id) =>
        int.TryParse(id, CultureInfo.InvariantCulture, out var number) ? All.FirstOrDefault(item => item.Id == number) : null;
}
