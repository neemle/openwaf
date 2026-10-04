using Microsoft.EntityFrameworkCore;
using Microsoft.EntityFrameworkCore.Infrastructure;
using Microsoft.EntityFrameworkCore.Storage;
using Microsoft.Extensions.DependencyInjection;
using OpenWaf.Domain.Engine;
using OpenWaf.Infrastructure.Persistence;

namespace OpenWaf.Edge.Startup;

/// <summary>
/// Brings the durable state up before the first request is served: schema,
/// then the guard's first snapshot.
///
/// The order matters. If the edge starts serving with an empty snapshot
/// because the database was still coming up, every operator block is
/// momentarily invisible — which is the one moment an abusive source is
/// guaranteed to be probing.
/// </summary>
internal sealed class EdgeStateWarmer(
    IServiceScopeFactory scopeFactory,
    EdgeStateStore state,
    IStreakTracker streaks,
    RateTracker rates,
    ILogger<EdgeStateWarmer> log) : IHostedService
{
    public async Task StartAsync(CancellationToken cancellationToken)
    {
        using var scope = scopeFactory.CreateScope();
        var db = scope.ServiceProvider.GetRequiredService<OpenWafDbContext>();

        // Migrations are the schema of record for the provider that actually
        // runs in production — PostgreSQL. A migration set is provider-shaped
        // SQL, so it is not applied to the SQLite default; there the schema is
        // created from the model instead. OPENWAF_SCHEMA=none leaves both alone
        // when an operator manages the schema themselves.
        var isSqlite = string.Equals(
            Environment.GetEnvironmentVariable("Database__Provider") ?? "sqlite",
            "sqlite", StringComparison.OrdinalIgnoreCase);
        var strategy = Environment.GetEnvironmentVariable("OPENWAF_SCHEMA")
            ?? (isSqlite ? "ensurecreated" : "migrate");

        switch (strategy.ToLowerInvariant())
        {
            case "ensurecreated":
                await CreateSchemaAsync(db, migrate: false, cancellationToken);
                break;
            case "migrate":
                await CreateSchemaAsync(db, migrate: true, cancellationToken);
                break;
            default:
                log.LogInformation("edge: schema management left to the operator (OPENWAF_SCHEMA={Strategy})", strategy);
                break;
        }

        await state.WarmUpAsync(cancellationToken);

        // The map bounds come from the policy, and both trackers read them once
        // rather than dereferencing the policy record per request. The streak
        // tracker's cap used to be set by nobody outside its own tests, so
        // maxTrackedSources bounded nothing in a running edge — the map grew to
        // the built-in 10 000 whatever the operator had asked for.
        streaks.Configure(state.Current.Policy);
        rates.Configure(state.Current.Policy);
        log.LogInformation(
            "edge: warmed up — {Operator} operator blocks, {Engine} engine bans, {Allow} allow entries",
            state.Current.OperatorBlocks.Count, state.Current.EngineBans.Count, state.Current.AllowEntries.Count);
    }

    /// <summary>
    /// Bring the schema up, and survive losing the race for it.
    ///
    /// Two edges on one database start at the same moment in every deployment
    /// that shares the block list — and in the shared-streak store (OPEN-52)
    /// that is the configuration, not an accident. Measured with two processes
    /// against one SQLite file: the first created the tables, the second died in
    /// <c>StartAsync</c> with <c>SQLite Error 1: 'table "allow_entries" already
    /// exists'</c>, hosting reported "Hosting failed to start", and the process
    /// never listened on its port. What has to be true is that the schema exists,
    /// not that this process was the one that made it, so the loser re-checks and
    /// carries on.
    /// </summary>
    private async Task CreateSchemaAsync(OpenWafDbContext db, bool migrate, CancellationToken ct)
    {
        try
        {
            if (migrate) await db.Database.MigrateAsync(ct);
            else await db.Database.EnsureCreatedAsync(ct);
        }
        catch (Exception ex)
        {
            // Give the winner a moment to finish, then ask the question that
            // matters. If the tables are there, this edge serves against them;
            // if they are not, the failure was something else and the process
            // must still refuse to start.
            await Task.Delay(TimeSpan.FromMilliseconds(500), ct);
            var creator = ((IInfrastructure<IServiceProvider>)db.Database).Instance
                .GetRequiredService<IRelationalDatabaseCreator>();
            if (!await creator.ExistsAsync(ct)) throw;
            log.LogWarning(
                "edge: the schema was being created by another instance ({Error}); continuing against it.",
                ex.Message);
        }
    }

    public Task StopAsync(CancellationToken cancellationToken) => Task.CompletedTask;
}
