namespace OpenWaf.Edge.Health;

/// <summary>
/// <c>dotnet OpenWaf.Edge.dll --healthcheck</c> answers the health endpoint of
/// a running instance and exits 0 or 1. The reference image uses this trick for
/// the same reason: a chiseled distroless base has no shell, no wget and no
/// curl, so the only thing a HEALTHCHECK can run is the binary itself.
/// </summary>
internal static class HealthcheckRunner
{
    public static async Task<int> RunAsync(string[] args)
    {
        var port = Environment.GetEnvironmentVariable("HEALTHCHECK_PORT") ?? "8080";
        var url = $"http://127.0.0.1:{port}/healthz";

        using var handler = new SocketsHttpHandler { ConnectTimeout = TimeSpan.FromSeconds(2) };
        using var http = new HttpClient(handler) { Timeout = TimeSpan.FromSeconds(4) };

        try
        {
            using var response = await http.GetAsync(url);
            return response.IsSuccessStatusCode ? 0 : 1;
        }
        catch
        {
            return 1;
        }
    }
}
