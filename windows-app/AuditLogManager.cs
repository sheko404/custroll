using System.Net.Http;
using System.Text.Json;

namespace Custroll.Windows;

public sealed record AuditEntry(
    string TimeIso,
    string DeviceId,
    string ClientIp,
    string AgentName,
    string Endpoint,
    string TwoFactorDecision
);

/// <summary>
/// Append-only local audit log (%APPDATA%\Custroll\audit_trail.jsonl) and server audit reader
/// (GET /api/audit using the device credential) for displaying recent agent actions.
/// </summary>
public static class AuditLogManager
{
    private static readonly HttpClient Http = new() { Timeout = TimeSpan.FromSeconds(15) };
    private static readonly object FileLock = new();
    private static readonly string DefaultLogPath = Path.Combine(
        Environment.GetFolderPath(Environment.SpecialFolder.ApplicationData),
        "Custroll",
        "audit_trail.jsonl");

    public static void AppendLocal(string command, string decision = "executed", string? customPath = null)
    {
        var path = customPath ?? DefaultLogPath;
        var entry = new
        {
            time_iso = DateTime.UtcNow.ToString("yyyy-MM-ddTHH:mm:ssZ"),
            device_id = BridgeConfig.GetDeviceId(),
            client_ip = "bridge",
            agent_name = string.IsNullOrWhiteSpace(BridgeConfig.ActiveControlSummary) ? "Agent" : BridgeConfig.ActiveControlSummary,
            endpoint = $"CMD {command}",
            two_factor_decision = decision
        };
        var line = JsonSerializer.Serialize(entry) + Environment.NewLine;
        lock (FileLock)
        {
            try
            {
                var dir = Path.GetDirectoryName(path);
                if (!string.IsNullOrEmpty(dir)) Directory.CreateDirectory(dir);
                File.AppendAllText(path, line);
            }
            catch { }
        }
    }

    public static List<AuditEntry> ReadLocalRecent(int limit = 50, string? customPath = null)
    {
        var path = customPath ?? DefaultLogPath;
        var cap = Math.Clamp(limit, 1, 200);
        if (!File.Exists(path)) return new List<AuditEntry>();
        string[] lines;
        lock (FileLock)
        {
            try { lines = File.ReadAllLines(path); }
            catch { return new List<AuditEntry>(); }
        }

        var list = new List<AuditEntry>();
        for (int i = lines.Length - 1; i >= 0 && list.Count < cap; i--)
        {
            var raw = lines[i].Trim();
            if (string.IsNullOrEmpty(raw)) continue;
            try
            {
                using var doc = JsonDocument.Parse(raw);
                var r = doc.RootElement;
                list.Add(ParseElement(r));
            }
            catch { }
        }
        return list;
    }

    public static async Task<List<AuditEntry>> FetchRecentAsync(int limit = 50)
    {
        var devSecret = BridgeConfig.GetDeviceSecret();
        var httpBase = BridgeConfig.GetHttpBaseUrl();
        if (!string.IsNullOrWhiteSpace(devSecret) && !string.IsNullOrWhiteSpace(httpBase))
        {
            try
            {
                using var req = new HttpRequestMessage(HttpMethod.Get, $"{httpBase}/api/audit?limit={Math.Clamp(limit, 1, 200)}");
                req.Headers.TryAddWithoutValidation("Authorization", $"Bearer {devSecret}");
                req.Headers.TryAddWithoutValidation("X-Custroll-Device-Secret", devSecret);
                using var resp = await Http.SendAsync(req);
                if (resp.IsSuccessStatusCode)
                {
                    var body = await resp.Content.ReadAsStringAsync();
                    using var doc = JsonDocument.Parse(body);
                    if (doc.RootElement.TryGetProperty("entries", out var arr) && arr.ValueKind == JsonValueKind.Array)
                    {
                        var outList = new List<AuditEntry>();
                        foreach (var el in arr.EnumerateArray())
                            outList.Add(ParseElement(el));
                        return outList;
                    }
                }
            }
            catch { }
        }
        return ReadLocalRecent(limit);
    }

    private static AuditEntry ParseElement(JsonElement r)
    {
        static string S(JsonElement el, string name) =>
            el.TryGetProperty(name, out var p) && p.ValueKind == JsonValueKind.String ? (p.GetString() ?? "") : "";
        return new AuditEntry(
            TimeIso: S(r, "time_iso"),
            DeviceId: S(r, "device_id"),
            ClientIp: S(r, "client_ip"),
            AgentName: S(r, "agent_name"),
            Endpoint: S(r, "endpoint"),
            TwoFactorDecision: S(r, "two_factor_decision"));
    }
}
