using OpenWaf.Infrastructure.Persistence;
using Xunit;

namespace OpenWaf.Tests.Unit;

/// <summary>
/// The claim a baseline is allowed to make (OPEN-55). A database that has no
/// migration history can only be migrated if the migrations that already ran are
/// written down first, and writing down one that did not run is how an upgrade
/// silently skips a table the operator is waiting for.
/// </summary>
public class SchemaBaselineTests
{
    private static readonly SchemaBaseline.Migration Initial = new(
        "20261001002803_InitialCreate",
        ["block_entries", "allow_entries", "country_rules", "edge_alerts", "source_observations", "policy_settings"]);

    private static readonly SchemaBaseline.Migration Rules = new(
        "20261004171633_AddRequestRules",
        ["block_entries", "allow_entries", "country_rules", "edge_alerts", "source_observations", "policy_settings",
         "request_rules", "source_streaks"]);

    private static IReadOnlySet<string> Set(params string[] tables) => tables.ToHashSet(StringComparer.OrdinalIgnoreCase);

    [Fact]
    public void An_empty_database_claims_nothing_because_the_migrations_describe_it_from_the_start()
    {
        Assert.Empty(SchemaBaseline.Choose([Initial, Rules], Set()));
    }

    [Fact]
    public void A_database_that_predates_a_table_claims_only_the_migration_that_ran()
    {
        var claimed = SchemaBaseline.Choose([Initial, Rules], Set(
            "block_entries", "allow_entries", "country_rules", "edge_alerts", "source_observations", "policy_settings"));

        Assert.Equal([Initial.Id], claimed);
    }

    [Fact]
    public void A_database_at_the_current_schema_claims_every_migration_so_the_migration_is_a_no_op()
    {
        var claimed = SchemaBaseline.Choose([Initial, Rules], Set(
            "block_entries", "allow_entries", "country_rules", "edge_alerts", "source_observations", "policy_settings",
            "request_rules", "source_streaks"));

        Assert.Equal([Initial.Id, Rules.Id], claimed);
    }

    [Fact]
    public void The_claim_stops_at_the_first_migration_it_cannot_confirm_so_a_later_one_is_never_claimed_alone()
    {
        // A database holding only what the second migration added cannot have
        // had the first one run: claiming the second would let the first be
        // skipped forever.
        var claimed = SchemaBaseline.Choose([Initial, Rules], Set("request_rules", "source_streaks"));

        Assert.Empty(claimed);
    }

    [Fact]
    public void Table_names_are_matched_the_way_the_provider_returns_them()
    {
        var claimed = SchemaBaseline.Choose([Initial, Rules], Set(
            "BLOCK_ENTRIES", "Allow_Entries", "Country_Rules", "Edge_Alerts", "Source_Observations", "Policy_Settings"));

        Assert.Equal([Initial.Id], claimed);
    }

    [Fact]
    public void A_migration_that_adds_nothing_of_its_own_is_still_recognised_by_the_model_it_describes()
    {
        // The table set is the migration's target model, not the operations it
        // performs, so a data-only or index-only migration in the middle of the
        // set does not break the chain.
        var backfill = new SchemaBaseline.Migration("20261005000000_BackfillNotes", Rules.Tables);

        var claimed = SchemaBaseline.Choose([Initial, Rules, backfill], Set(
            "block_entries", "allow_entries", "country_rules", "edge_alerts", "source_observations", "policy_settings",
            "request_rules", "source_streaks"));

        Assert.Equal([Initial.Id, Rules.Id, backfill.Id], claimed);
    }
}
