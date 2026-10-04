namespace OpenWaf.Infrastructure.Persistence;

/// <summary>
/// Which migrations may be claimed as already applied to a database that has no
/// <c>__EFMigrationsHistory</c> (OPEN-55).
///
/// The default schema step is <c>EnsureCreated</c>: it creates a missing
/// database and changes nothing about an existing one. So an upgrade keeps a
/// schema with every table except the new ones, and the migration set — the
/// thing that knows how to add them — cannot be used either, because a database
/// EnsureCreated made has no history table and <c>Migrate</c> would try to run
/// the initial migration over tables that are already there.
///
/// The claim this makes is narrow and checkable: a migration counts as applied
/// when every table its target model describes is already in the database. That
/// is exact while the project's migrations only add tables, which both of the
/// ones that exist do. It is not a general baseline: a migration that changes an
/// existing table cannot be recognised from the table's name, and this refuses
/// rather than guesses — the prefix stops at the first migration it cannot
/// confirm, so a later one is never applied on top of an unclaimed earlier one.
/// </summary>
public static class SchemaBaseline
{
    /// <param name="Id">the migration id, in the order the migration assembly lists them.</param>
    /// <param name="Tables">every table that migration's target model describes — not
    /// only the ones it creates, which is what makes a data-only or index-only
    /// migration recognisable too.</param>
    public sealed record Migration(string Id, IReadOnlyList<string> Tables);

    /// <summary>
    /// The migrations to write into the history table before migrating.
    /// Empty means "claim nothing": either the database is empty (the migrations
    /// will create it and record themselves), or the first thing the migration
    /// set describes is missing and nothing can be honestly claimed about the
    /// rest.
    /// </summary>
    public static IReadOnlyList<string> Choose(IReadOnlyList<Migration> migrations, IReadOnlySet<string> existingTables)
    {
        // An empty database is not an upgrade; it is a first install, and the
        // migrations describe it from the beginning.
        if (existingTables.Count == 0) return [];

        var claimed = new List<string>();
        foreach (var migration in migrations)
        {
            if (migration.Tables.Count > 0 && migration.Tables.All(existingTables.Contains))
            {
                claimed.Add(migration.Id);
                continue;
            }
            break;
        }

        return claimed;
    }
}
