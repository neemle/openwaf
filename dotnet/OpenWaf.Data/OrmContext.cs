#nullable enable
using System;
using System.Data.Common;

namespace OpenWaf.Data;

/// <summary>
/// What a generated query needs to run: a driver and a dialect, decided once at
/// composition rather than per call.
///
/// This is the seam that lets the same generated code serve both providers this
/// tree ships. It is taken from the neighbouring deployment's
/// <c>MicroOrm.OrmContext</c> (<c>~/work/tskr/app/lib/MicroOrmRuntime</c>), which
/// keeps the runtime driver-agnostic and supplies Npgsql at composition; here the
/// drivers are sqlite and Npgsql, chosen by the same <c>Database:Provider</c>
/// switch <c>Program.cs</c> already uses for EF.
/// </summary>
public sealed class OrmContext
{
    public DbDataSource DataSource { get; }
    public ISqlDialect Dialect { get; }

    public OrmContext(DbDataSource dataSource, ISqlDialect dialect)
    {
        DataSource = dataSource ?? throw new ArgumentNullException(nameof(dataSource));
        Dialect = dialect ?? throw new ArgumentNullException(nameof(dialect));
    }
}

/// <summary>
/// The provider-specific half of query rendering and row reading — and only that
/// half. The SQL text is built once; what differs is the identifier quoting, the
/// paging tail, and how a CLR value crosses to and from the wire.
///
/// The timestamp members are not decoration. This tree stores a
/// <see cref="DateTimeOffset"/> as a binary integer on sqlite and as native
/// <c>timestamptz</c> on PostgreSQL — the model does it deliberately, because
/// sqlite stores a timestamp as text and then refuses to compare it, which kills
/// every "is this ban still live" query at translation time (see
/// <c>OpenWafDbContext.StoreTimestampsAsIntegersOnSqlite</c>). A generated
/// materializer therefore cannot know how to read the column; the dialect does.
/// </summary>
public interface ISqlDialect
{
    string Quote(string identifier);

    /// <summary>The placeholder for the parameter at this ordinal, 0-based.</summary>
    string Param(int index);

    /// <summary>The paging tail, or empty when neither limit nor offset is set.</summary>
    string Page(int? limit, int? offset);

    string CountAllExpression { get; }

    string PingStatement { get; }

    /// <summary>How this provider stores a <see cref="DateTimeOffset"/> column.</summary>
    DateTimeOffset ReadDateTimeOffset(DbDataReader reader, int ordinal);

    /// <summary>The value to hand the driver for a DateTimeOffset parameter.</summary>
    object WriteDateTimeOffset(DateTimeOffset value);
}

/// <summary>sqlite, the provider the shipped image runs.</summary>
public sealed class SqliteDialect : ISqlDialect
{
    public static SqliteDialect Instance { get; } = new();

    public string Quote(string identifier) => "\"" + identifier.Replace("\"", "\"\"", StringComparison.Ordinal) + "\"";

    // Microsoft.Data.Sqlite binds named parameters, so one text works for both
    // providers and the rendered SQL stays readable in a log.
    public string Param(int index) => "@p" + index.ToString(System.Globalization.CultureInfo.InvariantCulture);

    public string Page(int? limit, int? offset)
    {
        if (limit is null && offset is null) return string.Empty;
        // sqlite requires LIMIT before OFFSET, and an OFFSET needs a LIMIT to
        // anchor it — -1 means "no limit" in sqlite's own grammar.
        return " LIMIT " + (limit ?? -1).ToString(System.Globalization.CultureInfo.InvariantCulture)
             + (offset is null ? string.Empty : " OFFSET " + offset.Value.ToString(System.Globalization.CultureInfo.InvariantCulture));
    }

    public string CountAllExpression => "COUNT(*)";

    public string PingStatement => "SELECT 1";

    /// <summary>
    /// The integer EF writes for this column, read back. The model puts a
    /// <see cref="DateTimeOffset"/> through EF's <c>DateTimeOffsetToBinaryConverter</c>
    /// on sqlite, and that encoding is the storage contract of every row the admin
    /// API has ever written — so this is not a format this project chose. It is
    /// reproduced here as <c>(localTicks / 1000) * 2048 + (offsetMinutes &amp; 2047)</c>
    /// and asserted equal to EF's own converter over a spread of instants
    /// (positive, negative and half-hour offsets, and DateTime.MinValue) in
    /// <c>SqliteTimestampEncodingTests</c>, so a provider upgrade that changes it
    /// is red in a test rather than wrong in production. Note the /1000: this
    /// column has microsecond resolution, and a round trip through it drops the
    /// sub-microsecond digits. That is EF's behaviour, not a bug added here.
    /// </summary>
    public DateTimeOffset ReadDateTimeOffset(DbDataReader reader, int ordinal)
    {
        var stored = reader.GetInt64(ordinal);
        var offsetMinutes = (int)(stored & 2047);
        if (offsetMinutes >= 1024) offsetMinutes -= 2048;
        return new DateTimeOffset((stored >> 11) * 1000, TimeSpan.FromMinutes(offsetMinutes));
    }

    public object WriteDateTimeOffset(DateTimeOffset value) =>
        (value.Ticks / 1000) * 2048 + ((int)value.Offset.TotalMinutes & 2047);
}

/// <summary>PostgreSQL, the provider a real deployment runs (migrations are its schema of record).</summary>
public sealed class PostgresDialect : ISqlDialect
{
    public static PostgresDialect Instance { get; } = new();

    public string Quote(string identifier) => "\"" + identifier.Replace("\"", "\"\"", StringComparison.Ordinal) + "\"";

    public string Param(int index) => "@p" + index.ToString(System.Globalization.CultureInfo.InvariantCulture);

    public string Page(int? limit, int? offset)
    {
        if (limit is null && offset is null) return string.Empty;
        return " LIMIT " + (limit ?? int.MaxValue).ToString(System.Globalization.CultureInfo.InvariantCulture)
             + (offset is null ? string.Empty : " OFFSET " + offset.Value.ToString(System.Globalization.CultureInfo.InvariantCulture));
    }

    public string CountAllExpression => "COUNT(*)";

    public string PingStatement => "SELECT 1";

    public DateTimeOffset ReadDateTimeOffset(DbDataReader reader, int ordinal) => reader.GetFieldValueAsync<DateTimeOffset>(ordinal).GetAwaiter().GetResult();

    public object WriteDateTimeOffset(DateTimeOffset value) => value;
}
