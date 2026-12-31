using System.Text.Json;

namespace Custroll.Windows;

public abstract record GenerationCheckResult
{
    public sealed record NotRequested : GenerationCheckResult;
    public sealed record Valid(long CheckedGeneration) : GenerationCheckResult;
    public sealed record InvalidParam(string Message) : GenerationCheckResult;
    public sealed record Stale(
        long RequestedGeneration,
        long CurrentGeneration,
        bool BumpedDueToForegroundChange = false
    ) : GenerationCheckResult
    {
        public string Code => "stale_node";
        public string Message => $"tree_generation {RequestedGeneration} is stale; current is {CurrentGeneration}.";
        public string Hint => "Re-read GET /api/screen and retry with the current generation.";
    }
}

public sealed record WindowHitInfo(
    string PackageName,
    string Type,
    string Title,
    int Left,
    int Top,
    int Right,
    int Bottom,
    bool Active
);

public sealed record DeliveryVerdict(
    bool Injected,
    bool Delivered,
    bool Changed,
    string Effect,
    bool PossiblyBlocked,
    string? BlockedBy
);

/// <summary>
/// Direct C# port of Custroll Android's TreeGuard:
/// strict tree_generation enforcement, text/masked verification, and injected/delivered/changed verdicts.
/// </summary>
public static class TreeGuard
{
    private static readonly HashSet<string> StrictProtectedProcesses = new(StringComparer.OrdinalIgnoreCase)
    {
        "consent",          // Windows UAC elevation prompt
        "credentialuibroker",
        "lockapp",
        "logonui"
    };

    private static readonly string[] ChromeTitles =
    {
        "taskbar", "shell_traywnd", "program manager"
    };

    public static long? ParseStrictLong(JsonElement el)
    {
        switch (el.ValueKind)
        {
            case JsonValueKind.Number:
                if (el.TryGetInt64(out var l)) return l;
                if (el.TryGetDouble(out var d) && double.IsFinite(d) && d % 1.0 == 0.0)
                    return (long)d;
                return null;
            case JsonValueKind.String:
                var s = el.GetString()?.Trim();
                if (!string.IsNullOrEmpty(s) && long.TryParse(s, out var parsed))
                    return parsed;
                return null;
            default:
                return null;
        }
    }

    public static GenerationCheckResult CheckGeneration(
        bool hasParam,
        bool isNull,
        JsonElement rawValue,
        long currentGen,
        string lastSnapshotFgPkg = "",
        string liveFgPkg = "")
    {
        if (!hasParam || isNull)
            return new GenerationCheckResult.NotRequested();

        var reqGen = ParseStrictLong(rawValue);
        if (reqGen is null)
            return new GenerationCheckResult.InvalidParam("tree_generation must be an integer.");

        if (reqGen.Value <= 0L || reqGen.Value != currentGen)
            return new GenerationCheckResult.Stale(reqGen.Value, currentGen, false);

        if (!string.IsNullOrEmpty(lastSnapshotFgPkg) &&
            !string.Equals(lastSnapshotFgPkg, "unknown", StringComparison.OrdinalIgnoreCase) &&
            !string.IsNullOrEmpty(liveFgPkg) &&
            !string.Equals(liveFgPkg, "unknown", StringComparison.OrdinalIgnoreCase) &&
            !string.Equals(liveFgPkg, lastSnapshotFgPkg, StringComparison.OrdinalIgnoreCase))
        {
            return new GenerationCheckResult.Stale(reqGen.Value, currentGen + 1L, true);
        }

        return new GenerationCheckResult.Valid(reqGen.Value);
    }

    public static bool MatchesCapturedText(string liveText, string targetText, int targetFullLength)
    {
        return targetFullLength > targetText.Length
            ? liveText.StartsWith(targetText, StringComparison.Ordinal)
            : string.Equals(liveText, targetText, StringComparison.Ordinal);
    }

    public static bool VerifyMaskedLength(string expectedText, string? actualAfter, bool showingHint, bool allowAppend)
    {
        if (string.IsNullOrEmpty(expectedText))
            return string.IsNullOrEmpty(actualAfter);
        if (showingHint || actualAfter is null)
            return false;
        return allowAppend
            ? actualAfter.Length >= expectedText.Length
            : actualAfter.Length == expectedText.Length;
    }

    public static List<string> NormalizeKeys(IEnumerable<string> rawKeys) =>
        rawKeys.Select(k => (k ?? "").Trim().ToUpperInvariant())
               .Where(k => k.Length > 0)
               .ToList();

    private static bool IsChromeStrip(WindowHitInfo win, int screenH)
    {
        var t = (win.Title ?? "").ToLowerInvariant();
        if (ChromeTitles.Any(c => t.Contains(c))) return true;
        var h = win.Bottom - win.Top;
        if (string.Equals(win.PackageName, "explorer", StringComparison.OrdinalIgnoreCase) &&
            win.Type == "system" && screenH > 0 && h < (int)(screenH * 0.14f))
            return true;
        return false;
    }

    public static string? FindProtectedTargetPackage(
        IReadOnlyList<WindowHitInfo> windows,
        string foregroundPackage,
        int screenH,
        int? tapX = null,
        int? tapY = null)
    {
        if (tapX.HasValue && tapY.HasValue)
        {
            var hit = windows.FirstOrDefault(w =>
                w.Type != "input_method" &&
                !IsChromeStrip(w, screenH) &&
                tapX.Value >= w.Left && tapX.Value <= w.Right &&
                tapY.Value >= w.Top && tapY.Value <= w.Bottom &&
                (w.Active || StrictProtectedProcesses.Contains(w.PackageName) || w.Type == "application"));
            if (hit != null)
            {
                return StrictProtectedProcesses.Contains(hit.PackageName) ? hit.PackageName : null;
            }
        }

        if (StrictProtectedProcesses.Contains(foregroundPackage))
            return foregroundPackage;

        var active = windows.FirstOrDefault(w => w.Active && w.Type != "input_method" && !IsChromeStrip(w, screenH));
        if (active != null && StrictProtectedProcesses.Contains(active.PackageName))
            return active.PackageName;

        return null;
    }

    public static DeliveryVerdict ComputeDeliveryVerdict(
        bool injected,
        bool usedGestureOnly,
        bool treeChanged,
        bool appChanged,
        bool eventFired,
        IReadOnlyList<WindowHitInfo> afterWindows,
        string foregroundPackage,
        int screenH,
        int? tapX = null,
        int? tapY = null)
    {
        var effect = appChanged
            ? "app_changed"
            : treeChanged
                ? "ime_or_system_changed"
                : "no_change";

        string? protectedPkg = (injected && usedGestureOnly && !treeChanged && !eventFired)
            ? FindProtectedTargetPackage(afterWindows, foregroundPackage, screenH, tapX, tapY)
            : null;

        bool possiblyBlocked = protectedPkg != null;
        return new DeliveryVerdict(
            Injected: injected,
            Delivered: injected && !possiblyBlocked,
            Changed: treeChanged,
            Effect: effect,
            PossiblyBlocked: possiblyBlocked,
            BlockedBy: protectedPkg
        );
    }
}
