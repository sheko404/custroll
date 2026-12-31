using System.Collections.Concurrent;
using System.Text.Json;

namespace Custroll.Windows;

public sealed class BridgeConfigData
{
    public string ServerUrl { get; set; } = BridgeConfig.DefaultServerUrl;
    public string Token { get; set; } = "";
    public string DeviceId { get; set; } = "";
    public string DeviceName { get; set; } = "";
    // Enabled by default for security on first use; user can optionally disable in Settings
    public bool TwoFactorEnabled { get; set; } = true;
    public bool SetupDone { get; set; } = false;
}

public static class BridgeConfig
{
    public const string DefaultServerUrl = "";
    public const string GitHubRepo = "sheko404/custroll";
    public const string AppVersion = "3.9.5";
    public const long AppVersionCode = 21L;

    private static readonly object FileLock = new();
    private static readonly string ConfigDir = Path.Combine(
        Environment.GetFolderPath(Environment.SpecialFolder.ApplicationData),
        "Custroll");
    private static readonly string ConfigPath = Path.Combine(ConfigDir, "config.json");

    private static readonly ConcurrentQueue<string> Logs = new();
    private static readonly List<Action> Listeners = new();
    private static readonly object ListenerLock = new();

    private static BridgeConfigData _data = LoadInternal();

    public static volatile string ConnectionStatus = "Disconnected";
    public static volatile bool IsBridgeRunning = false;

    public static void AddListener(Action listener)
    {
        lock (ListenerLock) Listeners.Add(listener);
    }

    public static void RemoveListener(Action listener)
    {
        lock (ListenerLock) Listeners.Remove(listener);
    }

    public static void NotifyListeners()
    {
        Action[] snapshot;
        lock (ListenerLock) snapshot = Listeners.ToArray();
        foreach (var l in snapshot)
        {
            try { l(); } catch { }
        }
    }

    public static void Log(string msg)
    {
        var ts = DateTime.Now.ToString("HH:mm:ss");
        Logs.Enqueue($"[{ts}] {msg}");
        while (Logs.Count > 80) Logs.TryDequeue(out _);
        NotifyListeners();
    }

    public static string GetLogsText() => string.Join(Environment.NewLine, Logs.ToArray());

    public static string NormalizeServerUrl(string? raw)
    {
        var trimmed = (raw ?? "").Trim().TrimEnd('/');
        if (string.IsNullOrEmpty(trimmed)) return "";
        if (trimmed.StartsWith("wss://", StringComparison.OrdinalIgnoreCase))
            return "wss://" + trimmed.Substring(6);
        if (trimmed.StartsWith("ws://", StringComparison.OrdinalIgnoreCase))
            return "ws://" + trimmed.Substring(5);
        if (trimmed.StartsWith("https://", StringComparison.OrdinalIgnoreCase))
            return "wss://" + trimmed.Substring(8);
        if (trimmed.StartsWith("http://", StringComparison.OrdinalIgnoreCase))
            return "ws://" + trimmed.Substring(7);
        return "wss://" + trimmed;
    }

    public static string GetServerUrl()
    {
        lock (FileLock)
        {
            var raw = string.IsNullOrWhiteSpace(_data.ServerUrl) ? DefaultServerUrl : _data.ServerUrl;
            return NormalizeServerUrl(raw);
        }
    }

    public static bool SetServerUrl(string? rawUrl)
    {
        var normalized = NormalizeServerUrl(rawUrl);
        bool changed;
        lock (FileLock)
        {
            var prev = NormalizeServerUrl(_data.ServerUrl);
            changed = !string.Equals(prev, normalized, StringComparison.OrdinalIgnoreCase);
            _data.ServerUrl = normalized;
            if (changed)
                _data.Token = "";
            SaveInternal();
        }
        NotifyListeners();
        return changed;
    }

    public static string GetHttpBaseUrl()
    {
        var ws = GetServerUrl();
        if (string.IsNullOrWhiteSpace(ws)) return "";
        if (ws.StartsWith("wss://", StringComparison.OrdinalIgnoreCase))
            return "https://" + ws.Substring(6);
        if (ws.StartsWith("ws://", StringComparison.OrdinalIgnoreCase))
            return "http://" + ws.Substring(5);
        return ws;
    }

    public static string GetToken()
    {
        lock (FileLock) return _data.Token?.Trim() ?? "";
    }

    public static string GetDeviceId()
    {
        lock (FileLock)
        {
            if (string.IsNullOrWhiteSpace(_data.DeviceId))
            {
                _data.DeviceId = "win-" + Guid.NewGuid().ToString("N")[..8];
                SaveInternal();
            }
            return _data.DeviceId;
        }
    }

    public static string GetDeviceName()
    {
        lock (FileLock)
        {
            if (string.IsNullOrWhiteSpace(_data.DeviceName))
            {
                _data.DeviceName = Environment.MachineName;
                SaveInternal();
            }
            return _data.DeviceName;
        }
    }

    public static bool GetTwoFactorEnabled()
    {
        lock (FileLock) return _data.TwoFactorEnabled;
    }

    public static void SetTwoFactorEnabled(bool enabled)
    {
        lock (FileLock)
        {
            _data.TwoFactorEnabled = enabled;
            SaveInternal();
        }
        NotifyListeners();
    }

    public static bool GetSetupDone()
    {
        lock (FileLock) return _data.SetupDone;
    }

    public static void SetSetupDone(bool done)
    {
        lock (FileLock)
        {
            _data.SetupDone = done;
            SaveInternal();
        }
    }

    public static void Save(string serverUrl, string token, string? deviceName = null)
    {
        lock (FileLock)
        {
            _data.ServerUrl = NormalizeServerUrl(serverUrl);
            _data.Token = (token ?? "").Trim().ToUpperInvariant();
            if (!string.IsNullOrWhiteSpace(deviceName))
                _data.DeviceName = deviceName.Trim();
            else if (string.IsNullOrWhiteSpace(_data.DeviceName))
                _data.DeviceName = Environment.MachineName;
            if (string.IsNullOrWhiteSpace(_data.DeviceId))
                _data.DeviceId = "win-" + Guid.NewGuid().ToString("N")[..8];
            SaveInternal();
        }
    }

    private static BridgeConfigData LoadInternal()
    {
        try
        {
            if (File.Exists(ConfigPath))
            {
                var json = File.ReadAllText(ConfigPath);
                var parsed = JsonSerializer.Deserialize<BridgeConfigData>(json);
                if (parsed != null) return parsed;
            }
        }
        catch { }
        return new BridgeConfigData
        {
            ServerUrl = DefaultServerUrl,
            DeviceId = "win-" + Guid.NewGuid().ToString("N")[..8],
            DeviceName = Environment.MachineName
        };
    }

    private static void SaveInternal()
    {
        try
        {
            Directory.CreateDirectory(ConfigDir);
            var tmp = ConfigPath + ".tmp";
            var json = JsonSerializer.Serialize(_data, new JsonSerializerOptions { WriteIndented = true });
            File.WriteAllText(tmp, json);
            File.Move(tmp, ConfigPath, overwrite: true);
        }
        catch { }
    }
}
