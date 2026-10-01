namespace OpenWaf.Domain.Policy;

/// <summary>Inclusive HTTP status range used to classify a response.</summary>
public readonly record struct StatusRange(int Low, int High)
{
    public bool Contains(int status) => status >= Low && status <= High;

    public override string ToString() => $"{Low}-{High}";

    /// <summary>Configuration path: a value that does not parse is not a
    /// reason to refuse to start, so it falls back. The admin API does not use
    /// this — it uses <see cref="TryParse"/> and answers 400, because an
    /// operator's write deserves to be told, not quietly ignored.</summary>
    public static StatusRange Parse(string? value, StatusRange fallback)
        => TryParse(value, out var parsed) ? parsed : fallback;

    public static bool TryParse(string? value, out StatusRange range)
    {
        range = default;
        if (string.IsNullOrWhiteSpace(value)) return false;
        var parts = value.Split('-', StringSplitOptions.TrimEntries);
        if (parts.Length != 2) return false;
        if (!int.TryParse(parts[0], out var lo) || !int.TryParse(parts[1], out var hi) || lo > hi) return false;
        range = new StatusRange(lo, hi);
        return true;
    }
}
