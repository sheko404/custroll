using System.Net.Http;
using System.Text;
using System.Text.Json;

namespace Custroll.Windows;

/// <summary>
/// Syncs the two app/server Settings switches ("Auto update" and
/// "Hide passwords and one-time codes from the agent") with GET/POST /api/settings
/// using the device credential.
/// </summary>
public static class AppSettingsManager
{
    private static readonly HttpClient Http = new() { Timeout = TimeSpan.FromSeconds(15) };

    public static async Task<(bool Ok, bool AutoUpdateEnabled, bool HideSensitiveEnabled)> FetchSettingsAsync()
    {
        var httpBase = BridgeConfig.GetHttpBaseUrl();
        var devSecret = BridgeConfig.GetDeviceSecret();
        bool localAuto = BridgeConfig.GetAutoUpdateEnabled();
        bool localHide = BridgeConfig.GetHideSensitiveEnabled();
        if (string.IsNullOrWhiteSpace(httpBase) || string.IsNullOrWhiteSpace(devSecret))
            return (false, localAuto, localHide);

        try
        {
            using var req = new HttpRequestMessage(HttpMethod.Get, $"{httpBase}/api/settings");
            req.Headers.TryAddWithoutValidation("Authorization", $"Bearer {devSecret}");
            req.Headers.TryAddWithoutValidation("X-Custroll-Device-Secret", devSecret);
            using var resp = await Http.SendAsync(req);
            if (!resp.IsSuccessStatusCode)
                return (false, localAuto, localHide);

            var body = await resp.Content.ReadAsStringAsync();
            using var doc = JsonDocument.Parse(body);
            var root = doc.RootElement;
            bool autoUpd = root.TryGetProperty("auto_update_enabled", out var aEl) &&
                           (aEl.ValueKind == JsonValueKind.True || aEl.ValueKind == JsonValueKind.False)
                ? aEl.GetBoolean()
                : localAuto;
            bool hideSens = root.TryGetProperty("hide_sensitive", out var hEl) &&
                            (hEl.ValueKind == JsonValueKind.True || hEl.ValueKind == JsonValueKind.False)
                ? hEl.GetBoolean()
                : localHide;

            BridgeConfig.SetAutoUpdateEnabled(autoUpd);
            BridgeConfig.SetHideSensitiveEnabled(hideSens);
            return (true, autoUpd, hideSens);
        }
        catch
        {
            return (false, localAuto, localHide);
        }
    }

    public static async Task<bool> SyncAutoUpdateAsync(bool enabled)
    {
        BridgeConfig.SetAutoUpdateEnabled(enabled);
        return await PostSettingsAsync(JsonSerializer.Serialize(new { auto_update_enabled = enabled }));
    }

    public static async Task<bool> SyncHideSensitiveAsync(bool enabled)
    {
        BridgeConfig.SetHideSensitiveEnabled(enabled);
        return await PostSettingsAsync(JsonSerializer.Serialize(new { hide_sensitive = enabled }));
    }

    private static async Task<bool> PostSettingsAsync(string jsonBody)
    {
        var httpBase = BridgeConfig.GetHttpBaseUrl();
        var devSecret = BridgeConfig.GetDeviceSecret();
        if (string.IsNullOrWhiteSpace(httpBase) || string.IsNullOrWhiteSpace(devSecret))
            return false;

        try
        {
            using var req = new HttpRequestMessage(HttpMethod.Post, $"{httpBase}/api/settings");
            req.Headers.TryAddWithoutValidation("Authorization", $"Bearer {devSecret}");
            req.Headers.TryAddWithoutValidation("X-Custroll-Device-Secret", devSecret);
            req.Content = new StringContent(jsonBody, Encoding.UTF8, "application/json");
            using var resp = await Http.SendAsync(req);
            return resp.IsSuccessStatusCode;
        }
        catch
        {
            return false;
        }
    }
}
