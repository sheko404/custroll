using System.Collections.Concurrent;
using System.Text.Json;

namespace Custroll.Windows;

public sealed class BridgeConfigData
{
    public string ServerUrl { get; set; } = BridgeConfig.DefaultServerUrl;
    public string Token { get; set; } = "";
    public string DeviceSecret { get; set; } = "";
    public string PairingSecret { get; set; } = "";
    public string DeviceId { get; set; } = "";
    public string DeviceName { get; set; } = "";
    // Enabled by default for security on first use; user can optionally disable in Settings
    public bool TwoFactorEnabled { get; set; } = true;
    public bool AutoUpdateEnabled { get; set; } = true;
    public bool HideSensitiveEnabled { get; set; } = true;
    public bool SetupDone { get; set; } = false;
    public string StopHotkey { get; set; } = "Ctrl+Shift+Escape";
    public string LastSeenServerUpdateId { get; set; } = "";
}

public static class BridgeConfig
{
    public const string DefaultServerUrl = "";
    public const string GitHubRepo = "sheko404/custroll";
    public const string AppVersion = "4.1.0";
    public const long AppVersionCode = 23L;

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
    public static volatile bool IsAgentControlling = false;
    public static volatile string ActiveControlSummary = "";
    public static volatile string HotkeyRegistrationError = "";
    public static Action<string, string>? OnServerUpdated;

    public static readonly string[] StopHotkeyPresets =
    {
        "Ctrl+Shift+Escape",
        "Ctrl+Alt+Escape",
        "Alt+Shift+Escape",
        "Ctrl+Shift+F12"
    };

    public static string GetStopHotkey()
    {
        lock (FileLock) return string.IsNullOrWhiteSpace(_data.StopHotkey) ? "Ctrl+Shift+Escape" : _data.StopHotkey.Trim();
    }

    public static void SetStopHotkey(string? hotkey)
    {
        lock (FileLock)
        {
            _data.StopHotkey = string.IsNullOrWhiteSpace(hotkey) ? "Ctrl+Shift+Escape" : hotkey.Trim();
            SaveInternal();
        }
        NotifyListeners();
    }

    public static bool IsModifierKey(Keys keyCode) =>
        keyCode is Keys.ControlKey or Keys.LControlKey or Keys.RControlKey
            or Keys.ShiftKey or Keys.LShiftKey or Keys.RShiftKey
            or Keys.Menu or Keys.LMenu or Keys.RMenu
            or Keys.LWin or Keys.RWin
            or Keys.Control or Keys.Shift or Keys.Alt;

    public static string FormatKeyName(Keys keyCode)
    {
        if (keyCode == Keys.Escape) return "Escape";
        if (keyCode == Keys.Space) return "Space";
        if (keyCode == Keys.Return) return "Enter";
        if (keyCode == Keys.Back) return "Backspace";
        if (keyCode == Keys.Prior) return "PageUp";
        if (keyCode == Keys.Next) return "PageDown";
        if (keyCode >= Keys.D0 && keyCode <= Keys.D9) return ((char)('0' + (keyCode - Keys.D0))).ToString();
        return keyCode.ToString();
    }

    public static string? FormatHotkey(bool ctrl, bool alt, bool shift, Keys keyCode, bool win = false)
    {
        if (keyCode == Keys.None || IsModifierKey(keyCode)) return null;
        if (!ctrl && !alt && !shift && !win) return null;
        var parts = new List<string>();
        if (ctrl) parts.Add("Ctrl");
        if (alt) parts.Add("Alt");
        if (shift) parts.Add("Shift");
        if (win) parts.Add("Win");
        parts.Add(FormatKeyName(keyCode));
        return string.Join("+", parts);
    }

    public static bool TryParseHotkey(string spec, out uint modifiers, out uint vk)
    {
        modifiers = NativeWin32.MOD_NOREPEAT;
        vk = 0;
        if (string.IsNullOrWhiteSpace(spec)) return false;
        foreach (var rawPart in spec.Split('+', StringSplitOptions.RemoveEmptyEntries | StringSplitOptions.TrimEntries))
        {
            var part = rawPart.ToUpperInvariant();
            if (part is "CTRL" or "CONTROL") modifiers |= NativeWin32.MOD_CONTROL;
            else if (part == "SHIFT") modifiers |= NativeWin32.MOD_SHIFT;
            else if (part == "ALT") modifiers |= NativeWin32.MOD_ALT;
            else if (part is "WIN" or "WINDOWS") modifiers |= NativeWin32.MOD_WIN;
            else if (part is "ESC" or "ESCAPE") vk = (uint)Keys.Escape;
            else if (part == "ENTER") vk = (uint)Keys.Return;
            else if (part == "BACKSPACE") vk = (uint)Keys.Back;
            else if (part == "PAGEUP") vk = (uint)Keys.Prior;
            else if (part == "PAGEDOWN") vk = (uint)Keys.Next;
            else if (part.Length == 1 && part[0] >= '0' && part[0] <= '9') vk = (uint)(Keys.D0 + (part[0] - '0'));
            else if (Enum.TryParse<Keys>(rawPart, ignoreCase: true, out var parsed) && !IsModifierKey(parsed)) vk = (uint)parsed;
        }
        return vk != 0 && (modifiers & ~NativeWin32.MOD_NOREPEAT) != 0;
    }

    public static void SetAgentControlling(bool active, string summary = "")
    {
        IsAgentControlling = active;
        ActiveControlSummary = active ? (summary ?? "") : "";
        NotifyListeners();
    }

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
            {
                _data.Token = "";
                _data.DeviceSecret = "";
            }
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

    public static string GetDeviceSecret()
    {
        lock (FileLock) return _data.DeviceSecret?.Trim() ?? "";
    }

    public static void SetDeviceSecret(string? secret)
    {
        lock (FileLock)
        {
            _data.DeviceSecret = (secret ?? "").Trim();
            SaveInternal();
        }
    }

    public static string GetPairingSecret()
    {
        lock (FileLock) return _data.PairingSecret?.Trim() ?? "";
    }

    public static void SetPairingSecret(string? secret)
    {
        lock (FileLock)
        {
            _data.PairingSecret = (secret ?? "").Trim();
            SaveInternal();
        }
    }

    public static void ClearDeviceCredentials()
    {
        lock (FileLock)
        {
            _data.Token = "";
            _data.DeviceSecret = "";
            _data.PairingSecret = "";
            SaveInternal();
        }
        NotifyListeners();
    }

    public static void SetDeviceId(string? id)
    {
        var clean = (id ?? "").Trim();
        if (string.IsNullOrEmpty(clean)) return;
        lock (FileLock)
        {
            _data.DeviceId = clean;
            SaveInternal();
        }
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

    public static bool GetAutoUpdateEnabled()
    {
        lock (FileLock) return _data.AutoUpdateEnabled;
    }

    public static void SetAutoUpdateEnabled(bool enabled)
    {
        lock (FileLock)
        {
            if (_data.AutoUpdateEnabled == enabled) return;
            _data.AutoUpdateEnabled = enabled;
            SaveInternal();
        }
        NotifyListeners();
    }

    public static bool GetHideSensitiveEnabled()
    {
        lock (FileLock) return _data.HideSensitiveEnabled;
    }

    public static void SetHideSensitiveEnabled(bool enabled)
    {
        lock (FileLock)
        {
            if (_data.HideSensitiveEnabled == enabled) return;
            _data.HideSensitiveEnabled = enabled;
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

    public static string GetLastSeenServerUpdateId()
    {
        lock (FileLock) return _data.LastSeenServerUpdateId?.Trim() ?? "";
    }

    public static void SetLastSeenServerUpdateId(string? updateId)
    {
        lock (FileLock)
        {
            _data.LastSeenServerUpdateId = (updateId ?? "").Trim();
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
