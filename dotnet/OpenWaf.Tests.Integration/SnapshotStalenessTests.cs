using System.Diagnostics;
using System.Net;
using Microsoft.Extensions.DependencyInjection;
using OpenWaf.Domain.Security;
using OpenWaf.Infrastructure.Persistence;

namespace OpenWaf.Tests.Integration;

/// <summary>
/// What the snapshot TTL buys and what it costs, in one process. The block is
/// written straight into the database — the way a *different* instance would
/// write it — because the admin API invalidates this process's snapshot on
/// purpose, which would hide the exact delay these tests are about.
/// </summary>
public sealed class SnapshotStalenessTests
{
    private const string Banned = "203.0.113.140";

    // The threshold is pushed out of reach on purpose: these tests ask when the
    // *snapshot* catches up with a ban written elsewhere. If the streak engine
    // banned the source itself half way through the polling, the assertion
    // would pass for a reason that has nothing to do with the TTL.


    private static async Task WriteBanAsAnotherInstanceWould(EdgeFixture f)
    {
        using var scope = f.Factory.Services.CreateScope();
        var db = scope.ServiceProvider.GetRequiredService<OpenWafDbContext>();
        db.Blocks.Add(new BlockEntry
        {
            SourceKey = Banned,
            Source = BlockSource.Engine,
            ExpiresAt = DateTimeOffset.UtcNow.AddHours(1),
            Reason = "written by another instance"
        });
        await db.SaveChangesAsync();
    }

    private static async Task<HttpStatusCode> Ask(EdgeFixture f)
    {
        using var request = new HttpRequestMessage(HttpMethod.Get, "/anything");
        request.Headers.TryAddWithoutValidation("X-Forwarded-For", Banned);
        using var response = await f.Client.SendAsync(request);
        return response.StatusCode;
    }

    [Fact]
    public async Task A_short_ttl_closes_the_window_on_a_block_this_process_did_not_write()
    {
        await using var f = new EdgeFixture(threshold: 1000, refreshTtlSeconds: 1);
        await WriteBanAsAnotherInstanceWould(f);

        // The first request is served from the snapshot taken at startup, which
        // has never heard of this ban. That is the documented, accepted state.
        Assert.Equal(HttpStatusCode.NotFound, await Ask(f));

        var clock = Stopwatch.StartNew();
        var answer = HttpStatusCode.NotFound;
        while (clock.Elapsed < TimeSpan.FromSeconds(10) && answer != HttpStatusCode.Forbidden)
        {
            await Task.Delay(100);
            answer = await Ask(f);
        }

        Assert.Equal(HttpStatusCode.Forbidden, answer);
        Assert.True(clock.Elapsed < TimeSpan.FromSeconds(5),
            $"a 1 s TTL should have closed the window inside 5 s; it took {clock.Elapsed.TotalSeconds:F1} s");
    }

    [Fact]
    public async Task A_long_ttl_keeps_serving_a_source_the_database_has_already_banned()
    {
        await using var f = new EdgeFixture(threshold: 1000, refreshTtlSeconds: 300);
        await WriteBanAsAnotherInstanceWould(f);

        // Same write, same request, different TTL. This is the propagation
        // delay measured across two containers in
        // research/2026-10-01-multi-instance/, reproduced in one process: the
        // block is in the database and the edge still lets the source through.
        for (var i = 0; i < 10; i++)
        {
            await Task.Delay(100);
            Assert.Equal(HttpStatusCode.NotFound, await Ask(f));
        }
    }

    [Fact]
    public async Task Healthz_reports_the_ttl_the_operator_actually_got()
    {
        await using var f = new EdgeFixture(refreshTtlSeconds: 7);
        Assert.Contains("\"snapshotTtlSeconds\":7", await f.Client.GetStringAsync("/healthz"));
    }

    [Fact]
    public async Task The_state_surface_carries_the_ttl_the_page_shows_it_against()
    {
        await using var f = new EdgeFixture(refreshTtlSeconds: 7);

        // The console reads /admin-api/state, not /healthz, and a snapshot age
        // without the TTL it is measured against is half a number { on a single
        // edge the TTL is invisible, behind a load balancer it *is* the delay a
        // ban has. So the endpoint the page reads has to carry it too, and the
        // compose gate asserts the value on the deployed image.
        // The admin surface is token-gated; /healthz is not, which is why the
        // test above can read the same value with a bare client and this one
        // cannot.
        using var request = new HttpRequestMessage(HttpMethod.Get, "/admin-api/state");
        request.Headers.TryAddWithoutValidation("X-Admin-Token", EdgeFixture.AdminToken);
        using var response = await f.Client.SendAsync(request);
        var json = await response.Content.ReadAsStringAsync();
        Assert.Contains("\"snapshotTtlSeconds\":7", json);
        Assert.Contains("\"snapshotAgeSeconds\"", json);
    }
}
