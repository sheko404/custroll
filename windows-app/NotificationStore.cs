using System.Text.RegularExpressions;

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
    public const string OtpPlaceholder = "[OTP_REDACTED]";
    private const int MaxNotifications = 100;
    private const int MaxToasts = 50;

    private static readonly Regex OtpKeywordRegex = new(
        @"\b(otp|one[-\s]?time|verification\s+code|verify\s+code|security\s+code|login\s+code|sign[-\s]?in\s+code|passcode|auth(?:entication)?\s+code|2fa|mfa|confirm(?:ation)?\s+code|pin\s+code|secret\s+code)\b|رمز\s*التحقق|كود\s*التحقق|رمز\s*التأكيد",
        RegexOptions.IgnoreCase | RegexOptions.Compiled);
    private static readonly Regex OtpDigitsRegex = new(
        @"\b\d{4,8}\b|\b\d{3}[\s-]\d{3}\b",
        RegexOptions.Compiled);
    private static readonly string[] AuthAppPackages = { "authenticator", "authy", "duomobile", "duosecurity", "aegis", "andotp", "okta" };

    public static bool IsOtpLike(string? packageName, string? text)
    {
        var t = (text ?? "").Trim();
        if (t.Length == 0 || !OtpDigitsRegex.IsMatch(t)) return false;
        if (OtpKeywordRegex.IsMatch(t)) return true;
        var p = (packageName ?? "").Trim().ToLowerInvariant();
        return AuthAppPackages.Any(a => p.Contains(a, StringComparison.Ordinal));
    }

    public static string RedactOtpText(string? packageName, string? text, string? contextText = "")
    {
        var t = (text ?? "").Trim();
        if (t.Length == 0) return "";
        var combined = string.IsNullOrEmpty(contextText) ? t : $"{contextText} {t}";
        return IsOtpLike(packageName, combined) ? OtpPlaceholder : t;
    }

    private static long _idSeq;
    private static readonly object LockObj = new();
    private static readonly LinkedList<CapturedNotice> Notifications = new();
    private static readonly LinkedList<CapturedNotice> Toasts = new();

    public static CapturedNotice? RecordToast(string packageName, string text, long? timestampMs = null, bool? hideSensitive = null)
    {
        bool hide = hideSensitive ?? BridgeConfig.GetHideSensitiveEnabled();
        var cleaned = hide ? RedactOtpText(packageName, text) : (text ?? "").Trim();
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
        bool ongoing = false,
        bool? hideSensitive = null)
    {
        var rawTitle = (title ?? "").Trim();
        var rawText = (text ?? "").Trim();
        var rawSub = (subText ?? "").Trim();
        if (rawTitle.Length == 0 && rawText.Length == 0 && rawSub.Length == 0) return null;
        bool hide = hideSensitive ?? BridgeConfig.GetHideSensitiveEnabled();
        string ct, cx, cs;
        if (hide)
        {
            var combined = $"{rawTitle} {rawText} {rawSub}";
            ct = IsOtpLike(packageName, rawTitle) ? OtpPlaceholder : rawTitle;
            cx = RedactOtpText(packageName, rawText, combined);
            cs = RedactOtpText(packageName, rawSub, combined);
        }
        else
        {
            ct = rawTitle;
            cx = rawText;
            cs = rawSub;
        }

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

    private static CapturedNotice SanitizeForQuery(CapturedNotice rec, bool hideSensitive)
    {
        if (!hideSensitive) return rec;
        if (rec.Kind == "toast")
        {
            var cleaned = RedactOtpText(rec.PackageName, rec.Text);
            return cleaned == rec.Text ? rec : rec with { Text = cleaned };
        }
        var combined = $"{rec.Title} {rec.Text} {rec.SubText}";
        var ct = IsOtpLike(rec.PackageName, rec.Title) ? OtpPlaceholder : rec.Title;
        var cx = RedactOtpText(rec.PackageName, rec.Text, combined);
        var cs = RedactOtpText(rec.PackageName, rec.SubText, combined);
        return (ct == rec.Title && cx == rec.Text && cs == rec.SubText)
            ? rec
            : rec with { Title = ct, Text = cx, SubText = cs };
    }

    public static List<CapturedNotice> QueryToasts(long sinceMs = 0L, string pkgFilter = "", string query = "", int limit = 50, bool? hideSensitive = null)
    {
        var cap = Math.Clamp(limit, 1, MaxToasts);
        bool hide = hideSensitive ?? BridgeConfig.GetHideSensitiveEnabled();
        lock (LockObj)
            return Toasts
                .Select(n => SanitizeForQuery(n, hide))
                .Where(n => MatchesFilter(n, sinceMs, pkgFilter, query))
                .Take(cap)
                .ToList();
    }

    public static List<CapturedNotice> QueryNotifications(long sinceMs = 0L, string pkgFilter = "", string query = "", int limit = 50, bool? hideSensitive = null)
    {
        var cap = Math.Clamp(limit, 1, MaxNotifications);
        bool hide = hideSensitive ?? BridgeConfig.GetHideSensitiveEnabled();
        lock (LockObj)
            return Notifications
                .Select(n => SanitizeForQuery(n, hide))
                .Where(n => MatchesFilter(n, sinceMs, pkgFilter, query))
                .Take(cap)
                .ToList();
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
