namespace VulnApi;

/// <summary>Something one user owns, such as a letter. The ids count up, as most real ones do, so they are easy to guess.</summary>
internal sealed record OwnedItem(int Id, string Owner, string Text);
