namespace Custroll.Windows;

public sealed record CapturedNotice(
    long Id,
    string Kind, // "notification" or "toast"
    string PackageName,
    string Title,
    string Text,
    string SubText,
    long TimestampMs,
    string Source,
    string Key = "",
    bool Ongoing = false
);

public static class NotificationStore
{
    private const int MaxNotifications = 100;
    private const int MaxToasts = 50;

    private static long _idSeq;
    private static readonly object LockObj = new();
    private static readonly LinkedList<CapturedNotice> Notifications = new();
    private static readonly LinkedList<CapturedNotice> Toasts = new();

    public static CapturedNotice? RecordToast(string packageName, string text, long? timestampMs = null)
    {
        var cleaned = (text ?? "").Trim();
        if (cleaned.Length == 0) return null;
        var rec = new CapturedNotice(
            Id: Interlocked.Increment(ref _idSeq),
            Kind: "toast",
            PackageName: string.IsNullOrWhiteSpace(packageName) ? "unknown" : packageName.Trim(),
            Title: "",
            Text: cleaned,
            SubText: "",
            TimestampMs: timestampMs ?? DateTimeOffset.UtcNow.ToUnixTimeMilliseconds(),
            Source: "uia_events"
        );
        lock (LockObj)
        {
            Toasts.AddFirst(rec);
            while (Toasts.Count > MaxToasts) Toasts.RemoveLast();
        }
        return rec;
    }

    public static CapturedNotice? RecordNotification(
        string packageName,
        string title,
        string text,
        string subText = "",
        long? timestampMs = null,
        string source = "uia_events",
        string key = "",
        bool ongoing = false)
    {
        var ct = (title ?? "").Trim();
        var cx = (text ?? "").Trim();
        var cs = (subText ?? "").Trim();
        if (ct.Length == 0 && cx.Length == 0 && cs.Length == 0) return null;

        var ts = timestampMs ?? DateTimeOffset.UtcNow.ToUnixTimeMilliseconds();
        var rec = new CapturedNotice(
            Id: Interlocked.Increment(ref _idSeq),
            Kind: "notification",
            PackageName: string.IsNullOrWhiteSpace(packageName) ? "unknown" : packageName.Trim(),
            Title: ct,
            Text: cx,
            SubText: cs,
            TimestampMs: ts,
            Source: source,
            Key: key ?? "",
            Ongoing: ongoing
        );

        lock (LockObj)
        {
            var dup = Notifications.FirstOrDefault(prev =>
                string.Equals(prev.PackageName, rec.PackageName, StringComparison.OrdinalIgnoreCase) &&
                prev.Title == rec.Title &&
                prev.Text == rec.Text &&
                Math.Abs(rec.TimestampMs - prev.TimestampMs) < 1500L);
            if (dup != null) return dup;

            Notifications.AddFirst(rec);
            while (Notifications.Count > MaxNotifications) Notifications.RemoveLast();
        }
        return rec;
    }

    public static bool MatchesFilter(CapturedNotice rec, long sinceMs = 0L, string pkgFilter = "", string query = "")
    {
        if (sinceMs > 0L && rec.TimestampMs < sinceMs) return false;
        var p = (pkgFilter ?? "").Trim().ToLowerInvariant();
        if (p.Length > 0 && !rec.PackageName.ToLowerInvariant().Contains(p)) return false;
        var q = (query ?? "").Trim().ToLowerInvariant();
        if (q.Length > 0 && q != "*")
        {
            var hit = rec.Title.ToLowerInvariant().Contains(q) ||
                      rec.Text.ToLowerInvariant().Contains(q) ||
                      rec.SubText.ToLowerInvariant().Contains(q) ||
                      rec.PackageName.ToLowerInvariant().Contains(q);
            if (!hit) return false;
        }
        return true;
    }

    public static List<CapturedNotice> QueryToasts(long sinceMs = 0L, string pkgFilter = "", string query = "", int limit = 50)
    {
        var cap = Math.Clamp(limit, 1, MaxToasts);
        lock (LockObj)
            return Toasts.Where(n => MatchesFilter(n, sinceMs, pkgFilter, query)).Take(cap).ToList();
    }

    public static List<CapturedNotice> QueryNotifications(long sinceMs = 0L, string pkgFilter = "", string query = "", int limit = 50)
    {
        var cap = Math.Clamp(limit, 1, MaxNotifications);
        lock (LockObj)
            return Notifications.Where(n => MatchesFilter(n, sinceMs, pkgFilter, query)).Take(cap).ToList();
    }

    public static void ClearAll()
    {
        lock (LockObj)
        {
            Notifications.Clear();
            Toasts.Clear();
        }
    }
}
