using System.Net;
using System.Text.Json;

namespace OpenWaf.Tests.Integration;

/// <summary>
/// The streak map is the one part of the state that lives only in memory, so
/// until now the console could only say how many sources it was tracking — not
/// which one is three refusals from a ban. These tests pin the read that fixed,
/// and the two properties it inherits: it is behind the admin token, and
/// fumbling it must never ban the person fumbling it.
/// </summary>
public sealed class AdminStreaksTests
{
    private const string Building = "203.0.113.180";
    private const string Recovered = "203.0.113.181";

    private static async Task GetAsync(EdgeFixture f, string path, string sourceIp)
    {
        using var request = new HttpRequestMessage(HttpMethod.Get, path);
        request.Headers.TryAddWithoutValidation("X-Forwarded-For", sourceIp);
        using var response = await f.Client.SendAsync(request);
    }

    private static async Task<(HttpStatusCode Status, JsonElement Body)> StreaksAsync(
        EdgeFixture f, bool withToken = true)
    {
        using var request = new HttpRequestMessage(HttpMethod.Get, "/admin-api/streaks");
        if (withToken) request.Headers.TryAddWithoutValidation("X-Admin-Token", EdgeFixture.AdminToken);
        using var response = await f.Client.SendAsync(request);
        var body = response.StatusCode == HttpStatusCode.OK
            ? JsonDocument.Parse(await response.Content.ReadAsStringAsync()).RootElement
            : default;
        return (response.StatusCode, body);
    }

    [Fact]
    public async Task A_source_mid_streak_is_listed_with_its_current_count_and_the_threshold_it_is_rising_toward()
    {
        await using var f = new EdgeFixture(threshold: 5);
        f.Upstream.StatusFor = path => path == "/ok" ? 200 : 404;

        for (var i = 0; i < 3; i++) await GetAsync(f, "/probe", Building);
        await GetAsync(f, "/probe", Recovered);
        await GetAsync(f, "/ok", Recovered);

        var (status, root) = await StreaksAsync(f);
        Assert.Equal(HttpStatusCode.OK, status);
        Assert.Equal("this-process", root.GetProperty("scope").GetString());
        Assert.Equal(5, root.GetProperty("threshold").GetInt32());
        Assert.Equal(2, root.GetProperty("trackedSources").GetInt32());

        var streaks = root.GetProperty("streaks");
        Assert.Equal(1, streaks.GetArrayLength());
        var only = streaks[0];
        Assert.Equal(Building, only.GetProperty("sourceKey").GetString());
        Assert.Equal(3, only.GetProperty("consecutiveRefusals").GetInt32());
    }

    [Fact]
    public async Task The_streak_listing_is_admin_only()
    {
        await using var f = new EdgeFixture();
        await GetAsync(f, "/probe", Building);

        var (status, _) = await StreaksAsync(f, withToken: false);
        Assert.Equal(HttpStatusCode.Unauthorized, status);
    }

    [Fact]
    public async Task Fumbling_the_streak_listing_never_bans_the_operator_reading_it()
    {
        await using var f = new EdgeFixture(threshold: 3);

        for (var i = 0; i < 8; i++)
        {
            var (status, _) = await StreaksAsync(f);
            Assert.Equal(HttpStatusCode.OK, status);
        }

        using var request = new HttpRequestMessage(HttpMethod.Get, "/probe");
        request.Headers.TryAddWithoutValidation("X-Forwarded-For", Building);
        using var proxied = await f.Client.SendAsync(request);
        Assert.Equal(HttpStatusCode.NotFound, proxied.StatusCode);
    }
}
