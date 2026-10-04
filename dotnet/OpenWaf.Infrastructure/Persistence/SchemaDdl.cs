using System.Text;
using System.Text.RegularExpressions;

namespace OpenWaf.Infrastructure.Persistence;

/// <summary>
/// The statements of a model-generated script that belong to a set of tables
/// (OPEN-55).
///
/// <c>GenerateCreateScript</c> emits the whole schema; an in-place upgrade must
/// run only what is missing, because running the rest would fail on tables that
/// already hold the operator's block list. The input here is EF's own output for
/// the provider in use — not hand-written DDL — so the columns, the types and
/// the indexes of a table added this way are exactly what a fresh database
/// would have got.
///
/// The shapes recognised are the three EF emits when it creates a table:
/// <c>CREATE TABLE "t" (…)</c>, <c>CREATE [UNIQUE] INDEX … ON "t" (…)</c> and
/// <c>ALTER TABLE "t" ADD CONSTRAINT …</c>. Anything else in the script is left
/// out, which is the safe direction: an unrecognised statement means a table
/// stays missing and the edge says so, rather than a statement running against a
/// table that was already there.
/// </summary>
public static class SchemaDdl
{
    private static readonly Regex CreateIndexOn = new(
        @"^CREATE\s+(?:UNIQUE\s+)?INDEX\s+.+\bON\s+""?(?<table>[A-Za-z0-9_]+)""?",
        RegexOptions.IgnoreCase | RegexOptions.Singleline | RegexOptions.Compiled);

    private static readonly Regex CreateOrAlterTable = new(
        @"^(?:CREATE\s+TABLE|ALTER\s+TABLE)\s+""?(?<table>[A-Za-z0-9_]+)""?",
        RegexOptions.IgnoreCase | RegexOptions.Singleline | RegexOptions.Compiled);

    public static IReadOnlyList<string> StatementsFor(string script, IReadOnlySet<string> tables)
    {
        var kept = new List<string>();
        foreach (var statement in Statements(script))
        {
            var owner = OwningTable(statement);
            if (owner is not null && tables.Contains(owner)) kept.Add(statement);
        }

        return kept;
    }

    /// <summary>
    /// One statement at a time. Batches are separated by <c>GO</c> on providers
    /// that have the concept (postgres) and by nothing at all on sqlite; a
    /// statement ends at a semicolon that closes its line.
    /// </summary>
    public static IReadOnlyList<string> Statements(string script)
    {
        var statements = new List<string>();
        var buffer = new StringBuilder();

        foreach (var raw in script.Replace("\r\n", "\n").Split('\n'))
        {
            var line = raw.TrimEnd();
            if (line.Trim().Equals("GO", StringComparison.OrdinalIgnoreCase))
            {
                Add(statements, buffer);
                continue;
            }

            if (line.Length == 0 && buffer.Length == 0) continue;

            buffer.AppendLine(raw);
            if (line.EndsWith(';')) Add(statements, buffer);
        }

        Add(statements, buffer);
        return statements;
    }

    private static void Add(List<string> statements, StringBuilder buffer)
    {
        var statement = buffer.ToString().Trim();
        if (statement.Length > 0) statements.Add(statement);
        buffer.Clear();
    }

    private static string? OwningTable(string statement)
    {
        var index = CreateIndexOn.Match(statement);
        if (index.Success) return index.Groups["table"].Value;

        var table = CreateOrAlterTable.Match(statement);
        return table.Success ? table.Groups["table"].Value : null;
    }
}
