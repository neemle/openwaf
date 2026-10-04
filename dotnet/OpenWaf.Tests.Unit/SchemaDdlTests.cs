using OpenWaf.Infrastructure.Persistence;
using Xunit;

namespace OpenWaf.Tests.Unit;

/// <summary>
/// Which statements of a model-generated script may run against a database that
/// already has other tables in it (OPEN-55). Running the whole script is the
/// destructive option — it fails on the tables holding the operator's block list
/// — so the filter has to keep everything that belongs to a missing table,
/// including its indexes, and nothing that belongs to a table that is there.
/// </summary>
public class SchemaDdlTests
{
    private const string Script = """
        CREATE TABLE "block_entries" (
            "Id" INTEGER NOT NULL CONSTRAINT "PK_block_entries" PRIMARY KEY AUTOINCREMENT,
            "SourceKey" TEXT NOT NULL
        );


        CREATE TABLE "request_rules" (
            "Id" INTEGER NOT NULL CONSTRAINT "PK_request_rules" PRIMARY KEY AUTOINCREMENT,
            "Pattern" TEXT NOT NULL
        );


        CREATE INDEX "IX_request_rules_ExpiresAt" ON "request_rules" ("ExpiresAt");


        CREATE INDEX "IX_block_entries_SourceKey" ON "block_entries" ("SourceKey");
        """;

    private static IReadOnlySet<string> Set(params string[] tables) => tables.ToHashSet(StringComparer.OrdinalIgnoreCase);

    [Fact]
    public void A_statement_is_split_at_the_semicolon_that_closes_its_line()
    {
        Assert.Equal(4, SchemaDdl.Statements(Script).Count);
    }

    [Fact]
    public void A_postgres_batch_separator_ends_a_statement_rather_than_joining_two()
    {
        var statements = SchemaDdl.Statements("""
            CREATE TABLE "a" ("Id" int);
            GO
            CREATE INDEX "ix_b" ON "b" ("Id");
            GO
            """);

        Assert.Equal(2, statements.Count);
        Assert.Contains("CREATE TABLE \"a\"", statements[0]);
        Assert.DoesNotContain("CREATE TABLE", statements[1]);
    }

    [Fact]
    public void A_missing_table_keeps_its_own_create_and_its_own_index()
    {
        var kept = SchemaDdl.StatementsFor(Script, Set("request_rules"));

        Assert.Equal(2, kept.Count);
        Assert.Contains("CREATE TABLE \"request_rules\"", kept[0]);
        Assert.Contains("IX_request_rules_ExpiresAt", kept[1]);
    }

    [Fact]
    public void A_table_that_is_already_there_is_never_touched_again()
    {
        var kept = SchemaDdl.StatementsFor(Script, Set("request_rules"));

        Assert.All(kept, statement => Assert.DoesNotContain("block_entries", statement));
    }

    [Fact]
    public void A_constraint_added_to_a_missing_table_belongs_to_that_table()
    {
        var kept = SchemaDdl.StatementsFor("""
            ALTER TABLE "source_streaks" ADD CONSTRAINT "FK_x" FOREIGN KEY ("a") REFERENCES "block_entries" ("Id");
            """, Set("source_streaks"));

        Assert.Single(kept);
    }

    [Fact]
    public void A_statement_this_filter_does_not_recognise_is_left_out_rather_than_run()
    {
        // Unrecognised means "do not run it": the safe failure is a table that
        // stays missing and is reported, not a statement executed against a
        // table that already holds data.
        var kept = SchemaDdl.StatementsFor("INSERT INTO \"request_rules\" (\"Pattern\") VALUES ('x');", Set("request_rules"));

        Assert.Empty(kept);
    }

    [Fact]
    public void Nothing_is_kept_for_a_table_that_is_not_asked_for()
    {
        Assert.Empty(SchemaDdl.StatementsFor(Script, Set()));
    }
}
