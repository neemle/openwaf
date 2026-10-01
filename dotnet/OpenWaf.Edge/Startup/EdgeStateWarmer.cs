using Microsoft.EntityFrameworkCore;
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
                await db.Database.EnsureCreatedAsync(cancellationToken);
                break;
            case "migrate":
                await db.Database.MigrateAsync(cancellationToken);
                break;
            default:
                log.LogInformation("edge: schema management left to the operator (OPENWAF_SCHEMA={Strategy})", strategy);
                break;
        }

        await state.WarmUpAsync(cancellationToken);
        log.LogInformation(
            "edge: warmed up — {Operator} operator blocks, {Engine} engine bans, {Allow} allow entries",
            state.Current.OperatorBlocks.Count, state.Current.EngineBans.Count, state.Current.AllowEntries.Count);
    }

    public Task StopAsync(CancellationToken cancellationToken) => Task.CompletedTask;
}
