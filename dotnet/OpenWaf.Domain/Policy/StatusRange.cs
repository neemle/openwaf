namespace OpenWaf.Domain.Policy;

/// <summary>Inclusive HTTP status range used to classify a response.</summary>
public readonly record struct StatusRange(int Low, int High)
{
    public bool Contains(int status) => status >= Low && status <= High;

    public override string ToString() => $"{Low}-{High}";

    public static StatusRange Parse(string? value, StatusRange fallback)
    {
        if (string.IsNullOrWhiteSpace(value)) return fallback;
        var parts = value.Split('-', StringSplitOptions.TrimEntries);
        if (parts.Length != 2) return fallback;
        return int.TryParse(parts[0], out var lo) && int.TryParse(parts[1], out var hi) && lo <= hi
            ? new StatusRange(lo, hi)
            : fallback;
    }
}
