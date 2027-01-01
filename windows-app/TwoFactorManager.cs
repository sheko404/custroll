using System.Net.Http;
using System.Text;
using System.Text.Json;

namespace Custroll.Windows;

public sealed record TwoFactorRequest(
    string ChallengeId,
    string ClientIp,
    string Location,
    string UserAgent,
    string Endpoint,
    long TimestampSec,
    int TimeoutSec,
    DateTime ReceivedAtUtc,
    string AgentName = "Unidentified Agent",
    string Method = "",
    string Path = "",
    string Nonce = "")
{
    public int RemainingSeconds(DateTime? nowUtc = null)
    {
        var now = nowUtc ?? DateTime.UtcNow;
        var elapsed = (int)Math.Max(0, (now - ReceivedAtUtc).TotalSeconds);
        return Math.Max(0, TimeoutSec - elapsed);
    }

    public static TwoFactorRequest? FromJson(JsonElement root)
    {
        var id = root.TryGetProperty("challenge_id", out var idEl) ? (idEl.GetString() ?? "").Trim() : "";
        if (string.IsNullOrEmpty(id)) return null;

        string Str(string name, string fallback)
        {
            if (root.TryGetProperty(name, out var el) && el.ValueKind == JsonValueKind.String)
            {
                var v = (el.GetString() ?? "").Trim();
                if (!string.IsNullOrEmpty(v)) return v;
            }
            return fallback;
        }

        long ts = DateTimeOffset.UtcNow.ToUnixTimeSeconds();
        if (root.TryGetProperty("timestamp", out var tsEl) && tsEl.ValueKind == JsonValueKind.Number && tsEl.TryGetInt64(out var parsedTs))
            ts = parsedTs;

        int timeoutSec = 60;
        if (root.TryGetProperty("timeout_sec", out var toEl) && toEl.ValueKind == JsonValueKind.Number && toEl.TryGetInt32(out var parsedTo))
            timeoutSec = Math.Clamp(parsedTo, 5, 600);

        return new TwoFactorRequest(
            ChallengeId: id,
            ClientIp: Str("client_ip", "Unknown"),
            Location: Str("location", "Unknown location"),
            UserAgent: Str("user_agent", "Unknown Client"),
            Endpoint: Str("endpoint", "Login"),
            TimestampSec: ts,
            TimeoutSec: timeoutSec,
            ReceivedAtUtc: DateTime.UtcNow,
            AgentName: Str("agent_name", "Unidentified Agent"),
            Method: Str("method", ""),
            Path: Str("path", ""),
            Nonce: Str("nonce", ""));
    }
}

public sealed record TwoFactorRuleInfo(
    string RuleId,
    string ClientIp,
    string Mode,
    string Location,
    string AgentName,
    long ExpiresAtSec);

public readonly record struct DurationValidationResult(bool Valid, int Value, string UnitKey, string Error);

public static class TwoFactorDurationValidator
{
    public static readonly string[] Units = ["Minutes", "Hours", "Days", "Weeks"];

    public static DurationValidationResult Validate(string? rawAmount, string? unitLabel)
    {
        var trimmed = (rawAmount ?? "").Trim();
        if (string.IsNullOrEmpty(trimmed))
            return new DurationValidationResult(false, 0, "", "Please enter a number.");

        if (!int.TryParse(trimmed, out int num) || num <= 0)
            return new DurationValidationResult(false, 0, "", "Please enter a valid number greater than 0.");

        var unitKey = (unitLabel ?? "").Trim().ToLowerInvariant();
        long mult = unitKey switch
        {
            "minute" or "minutes" => 60L,
            "hour" or "hours" => 3600L,
            "day" or "days" => 86400L,
            "week" or "weeks" => 7L * 86400L,
            _ => 0L
        };
        if (mult == 0L)
            return new DurationValidationResult(false, 0, "", "Please choose Minutes, Hours, Days, or Weeks.");

        if (num * mult > 365L * 86400L)
            return new DurationValidationResult(false, 0, "", "Duration cannot exceed 365 days.");

        return new DurationValidationResult(true, num, unitKey, "");
    }
}

public static class TwoFactorManager
{
    private static readonly HttpClient Http = new() { Timeout = TimeSpan.FromSeconds(15) };
    private static readonly object StateLock = new();
    private static TwoFactorRequest? _activeRequest;

    public static volatile BridgeWebSocketClient? ActiveWsClient;
    public static Action<TwoFactorRequest>? OnTwoFactorRequest;
    public static Action<string>? OnTwoFactorCancelled;

    public static TwoFactorRequest? GetActiveRequest()
    {
        lock (StateLock) return _activeRequest;
    }

    public static void HandleIncomingRequest(JsonElement root)
    {
        var req = TwoFactorRequest.FromJson(root);
        if (req == null) return;

        lock (StateLock) _activeRequest = req;
        BridgeConfig.Log($"2FA login request from {req.ClientIp} ({req.Location})");
        try { OnTwoFactorRequest?.Invoke(req); } catch { }
    }

    public static void HandleIncomingCancel(string challengeId)
    {
        bool matched = false;
        lock (StateLock)
        {
            if (_activeRequest != null && (string.IsNullOrEmpty(challengeId) || _activeRequest.ChallengeId == challengeId))
            {
                _activeRequest = null;
                matched = true;
            }
        }
        if (matched)
        {
            BridgeConfig.Log("2FA login request expired or cancelled.");
            try { OnTwoFactorCancelled?.Invoke(challengeId); } catch { }
        }
    }

    public static async Task<bool> SubmitDecisionAsync(
        string challengeId,
        string decision,
        int? durationValue = null,
        string durationUnit = "")
    {
        lock (StateLock)
        {
            if (_activeRequest?.ChallengeId == challengeId)
                _activeRequest = null;
        }
        try { OnTwoFactorCancelled?.Invoke(challengeId); } catch { }

        bool wsSent = false;
        var wsClient = ActiveWsClient;
        if (wsClient != null)
        {
            wsSent = await wsClient.SendTwoFactorResponseAsync(challengeId, decision, durationValue, durationUnit);
        }

        BridgeConfig.Log($"2FA decision sent: {decision} (ws={wsSent})");
        if (wsSent) return true;

        return await PostRespondHttpFallbackAsync(challengeId, decision, durationValue, durationUnit);
    }

    public static async Task<bool> SyncSettingToServerAsync(bool enabled)
    {
        BridgeConfig.SetTwoFactorEnabled(enabled);

        var wsClient = ActiveWsClient;
        if (wsClient != null)
        {
            await wsClient.SendTwoFactorSettingAsync(enabled);
        }

        var devSecret = BridgeConfig.GetDeviceSecret();
        var httpBase = BridgeConfig.GetHttpBaseUrl();
        if (string.IsNullOrWhiteSpace(devSecret) || string.IsNullOrWhiteSpace(httpBase)) return true;

        try
        {
            var payload = JsonSerializer.Serialize(new
            {
                enabled,
                device_id = BridgeConfig.GetDeviceId()
            });
            using var req = new HttpRequestMessage(HttpMethod.Post, $"{httpBase}/api/2fa/settings")
            {
                Content = new StringContent(payload, Encoding.UTF8, "application/json")
            };
            req.Headers.TryAddWithoutValidation("Authorization", $"Bearer {devSecret}");
            req.Headers.TryAddWithoutValidation("X-Custroll-Device-Secret", devSecret);
            using var resp = await Http.SendAsync(req);
            return resp.IsSuccessStatusCode;
        }
        catch (Exception ex)
        {
            BridgeConfig.Log($"2FA settings sync error: {ex.Message}");
            return false;
        }
    }

    public static async Task<(bool Ok, bool Enabled, int RulesCount)> GetSettingsInfoAsync()
    {
        var devSecret = BridgeConfig.GetDeviceSecret();
        var httpBase = BridgeConfig.GetHttpBaseUrl();
        if (string.IsNullOrWhiteSpace(devSecret) || string.IsNullOrWhiteSpace(httpBase)) return (false, BridgeConfig.GetTwoFactorEnabled(), 0);

        try
        {
            var devId = Uri.EscapeDataString(BridgeConfig.GetDeviceId());
            using var req = new HttpRequestMessage(HttpMethod.Get, $"{httpBase}/api/2fa/settings?device_id={devId}");
            req.Headers.TryAddWithoutValidation("Authorization", $"Bearer {devSecret}");
            req.Headers.TryAddWithoutValidation("X-Custroll-Device-Secret", devSecret);
            using var resp = await Http.SendAsync(req);
            if (!resp.IsSuccessStatusCode) return (false, BridgeConfig.GetTwoFactorEnabled(), 0);
            var body = await resp.Content.ReadAsStringAsync();
            using var doc = JsonDocument.Parse(body);
            bool enabled = doc.RootElement.TryGetProperty("enabled", out var eEl) && eEl.ValueKind == JsonValueKind.True;
            int count = doc.RootElement.TryGetProperty("rules_count", out var cEl) && cEl.TryGetInt32(out var c) ? c : 0;
            return (true, enabled, count);
        }
        catch
        {
            return (false, BridgeConfig.GetTwoFactorEnabled(), 0);
        }
    }

    public static async Task<(bool Ok, List<TwoFactorRuleInfo> Rules)> GetRulesAsync()
    {
        var devSecret = BridgeConfig.GetDeviceSecret();
        var httpBase = BridgeConfig.GetHttpBaseUrl();
        if (string.IsNullOrWhiteSpace(devSecret) || string.IsNullOrWhiteSpace(httpBase))
            return (false, new List<TwoFactorRuleInfo>());

        try
        {
            var devId = Uri.EscapeDataString(BridgeConfig.GetDeviceId());
            using var req = new HttpRequestMessage(HttpMethod.Get, $"{httpBase}/api/2fa/settings?device_id={devId}");
            req.Headers.TryAddWithoutValidation("Authorization", $"Bearer {devSecret}");
            req.Headers.TryAddWithoutValidation("X-Custroll-Device-Secret", devSecret);
            using var resp = await Http.SendAsync(req);
            if (!resp.IsSuccessStatusCode) return (false, new List<TwoFactorRuleInfo>());
            var body = await resp.Content.ReadAsStringAsync();
            using var doc = JsonDocument.Parse(body);
            var list = new List<TwoFactorRuleInfo>();
            if (doc.RootElement.TryGetProperty("rules", out var rulesEl) && rulesEl.ValueKind == JsonValueKind.Object)
            {
                foreach (var prop in rulesEl.EnumerateObject())
                {
                    var r = prop.Value;
                    string rid = r.TryGetProperty("rule_id", out var ridEl) ? (ridEl.GetString() ?? prop.Name) : prop.Name;
                    string ip = r.TryGetProperty("client_ip", out var ipEl) ? (ipEl.GetString() ?? prop.Name) : prop.Name;
                    string mode = r.TryGetProperty("mode", out var mEl) ? (mEl.GetString() ?? "always") : "always";
                    string loc = r.TryGetProperty("location", out var lEl) ? (lEl.GetString() ?? "") : "";
                    string ag = r.TryGetProperty("agent_name", out var aEl) ? (aEl.GetString() ?? "") : "";
                    long exp = r.TryGetProperty("expires_at", out var eEl) && eEl.TryGetDouble(out var d) ? (long)d : 0L;
                    list.Add(new TwoFactorRuleInfo(rid, ip, mode, loc, ag, exp));
                }
            }
            return (true, list);
        }
        catch
        {
            return (false, new List<TwoFactorRuleInfo>());
        }
    }

    public static async Task<bool> RevokeRuleAsync(string ruleKey)
    {
        var devSecret = BridgeConfig.GetDeviceSecret();
        var httpBase = BridgeConfig.GetHttpBaseUrl();
        if (string.IsNullOrWhiteSpace(devSecret) || string.IsNullOrWhiteSpace(httpBase) || string.IsNullOrWhiteSpace(ruleKey))
            return false;

        try
        {
            using var req = new HttpRequestMessage(HttpMethod.Delete, $"{httpBase}/api/2fa/rules/{Uri.EscapeDataString(ruleKey)}");
            req.Headers.TryAddWithoutValidation("Authorization", $"Bearer {devSecret}");
            req.Headers.TryAddWithoutValidation("X-Custroll-Device-Secret", devSecret);
            using var resp = await Http.SendAsync(req);
            return resp.IsSuccessStatusCode;
        }
        catch
        {
            return false;
        }
    }

    public static async Task<(bool Ok, int Cleared)> ClearSavedApprovalsAsync()
    {
        var devSecret = BridgeConfig.GetDeviceSecret();
        var httpBase = BridgeConfig.GetHttpBaseUrl();
        if (string.IsNullOrWhiteSpace(devSecret) || string.IsNullOrWhiteSpace(httpBase)) return (false, 0);

        try
        {
            using var req = new HttpRequestMessage(HttpMethod.Post, $"{httpBase}/api/2fa/clear")
            {
                Content = new StringContent("{}", Encoding.UTF8, "application/json")
            };
            req.Headers.TryAddWithoutValidation("Authorization", $"Bearer {devSecret}");
            req.Headers.TryAddWithoutValidation("X-Custroll-Device-Secret", devSecret);
            using var resp = await Http.SendAsync(req);
            if (!resp.IsSuccessStatusCode) return (false, 0);
            var body = await resp.Content.ReadAsStringAsync();
            using var doc = JsonDocument.Parse(body);
            int cleared = doc.RootElement.TryGetProperty("cleared", out var cEl) && cEl.TryGetInt32(out var c) ? c : 0;
            return (true, cleared);
        }
        catch
        {
            return (false, 0);
        }
    }

    private static async Task<bool> PostRespondHttpFallbackAsync(
        string challengeId,
        string decision,
        int? durationValue,
        string durationUnit)
    {
        var devSecret = BridgeConfig.GetDeviceSecret();
        var httpBase = BridgeConfig.GetHttpBaseUrl();
        if (string.IsNullOrWhiteSpace(devSecret) || string.IsNullOrWhiteSpace(httpBase)) return false;

        try
        {
            var payload = JsonSerializer.Serialize(new
            {
                challenge_id = challengeId,
                decision,
                duration_value = durationValue,
                duration_unit = durationUnit
            });
            using var req = new HttpRequestMessage(HttpMethod.Post, $"{httpBase}/api/2fa/respond")
            {
                Content = new StringContent(payload, Encoding.UTF8, "application/json")
            };
            req.Headers.TryAddWithoutValidation("Authorization", $"Bearer {devSecret}");
            req.Headers.TryAddWithoutValidation("X-Custroll-Device-Secret", devSecret);
            using var resp = await Http.SendAsync(req);
            return resp.IsSuccessStatusCode;
        }
        catch (Exception ex)
        {
            BridgeConfig.Log($"2FA HTTP fallback failed: {ex.Message}");
            return false;
        }
    }
}
