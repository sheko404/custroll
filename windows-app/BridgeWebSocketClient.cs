using System.Net.Http;
using System.Net.WebSockets;
using System.Text;
using System.Text.Json;
using System.Text.Json.Nodes;

namespace Custroll.Windows;

public sealed class BridgeWebSocketClient : IDisposable
{
    private static readonly HttpClient TicketHttp = new() { Timeout = TimeSpan.FromSeconds(15) };
    private readonly WindowsBridgeController _controller;
    private readonly SemaphoreSlim _sendLock = new(1, 1);
    private CancellationTokenSource? _cts;
    private Task? _loopTask;
    private volatile ClientWebSocket? _activeWs;
    private volatile bool _serverRestarting;
    private int _requestedReconnectDelaySec = 2;
    private volatile int _lockoutBackoffSec = 0;
    private volatile bool _revokedStop = false;

    public BridgeWebSocketClient(WindowsBridgeController controller)
    {
        _controller = controller;
    }

    public void Start()
    {
        Stop();
        BridgeConfig.IsBridgeRunning = true;
        TwoFactorManager.ActiveWsClient = this;
        _cts = new CancellationTokenSource();
        _loopTask = Task.Run(() => RunLoopAsync(_cts.Token));
        BridgeConfig.NotifyListeners();
    }

    public void Stop()
    {
        BridgeConfig.IsBridgeRunning = false;
        BridgeConfig.SetAgentControlling(false);
        if (TwoFactorManager.ActiveWsClient == this)
            TwoFactorManager.ActiveWsClient = null;
        _activeWs = null;
        try { _cts?.Cancel(); } catch { }
        try { _loopTask?.Wait(1500); } catch { }
        _cts?.Dispose();
        _cts = null;
        _loopTask = null;
        BridgeConfig.ConnectionStatus = "Disconnected";
        BridgeConfig.Log("Bridge stopped.");
    }

    public async Task<bool> SendTwoFactorResponseAsync(
        string challengeId,
        string decision,
        int? durationValue = null,
        string durationUnit = "")
    {
        var ws = _activeWs;
        if (ws == null || ws.State != WebSocketState.Open) return false;
        try
        {
            var payload = new JsonObject
            {
                ["type"] = "two_factor_response",
                ["challenge_id"] = challengeId,
                ["decision"] = decision
            };
            if (durationValue.HasValue) payload["duration_value"] = durationValue.Value;
            if (!string.IsNullOrEmpty(durationUnit)) payload["duration_unit"] = durationUnit;
            await SendJsonAsync(ws, payload.ToJsonString(), CancellationToken.None);
            return true;
        }
        catch
        {
            return false;
        }
    }

    private async Task RunLoopAsync(CancellationToken ct)
    {
        int backoffSec = 2;
        while (!ct.IsCancellationRequested)
        {
            var baseUrl = BridgeConfig.GetServerUrl();
            var deviceSecret = BridgeConfig.GetDeviceSecret();
            var deviceId = BridgeConfig.GetDeviceId();
            var deviceName = BridgeConfig.GetDeviceName();

            if (string.IsNullOrWhiteSpace(baseUrl) || string.IsNullOrWhiteSpace(deviceSecret))
            {
                BridgeConfig.ConnectionStatus = "Device not paired";
                BridgeConfig.Log("Cannot connect: Server URL or device credential is missing.");
                return;
            }

            var wsBase = baseUrl
                .Replace("https://", "wss://", StringComparison.OrdinalIgnoreCase)
                .Replace("http://", "ws://", StringComparison.OrdinalIgnoreCase)
                .TrimEnd('/');
            var httpBase = BridgeConfig.GetHttpBaseUrl();

            string wsTicket = "";
            int ticketLockoutSec = 0;
            bool ticketUnauthorized = false;
            try
            {
                using var ticketReq = new HttpRequestMessage(HttpMethod.Post, $"{httpBase}/api/ws/ticket");
                ticketReq.Headers.TryAddWithoutValidation("Authorization", $"Bearer {deviceSecret}");
                ticketReq.Headers.TryAddWithoutValidation("X-Custroll-Device-Secret", deviceSecret);
                using var ticketResp = await TicketHttp.SendAsync(ticketReq, ct);
                if (ticketResp.IsSuccessStatusCode)
                {
                    var tBody = await ticketResp.Content.ReadAsStringAsync(ct);
                    using var tDoc = JsonDocument.Parse(tBody);
                    if (tDoc.RootElement.TryGetProperty("ticket", out var tEl))
                        wsTicket = (tEl.GetString() ?? "").Trim();
                }
                else if ((int)ticketResp.StatusCode == 429)
                {
                    int retryAfter = 60;
                    if (ticketResp.Headers.TryGetValues("Retry-After", out var vals))
                    {
                        var first = vals.FirstOrDefault()?.Trim();
                        if (int.TryParse(first, out var parsed) && parsed > 0)
                            retryAfter = parsed;
                    }
                    ticketLockoutSec = Math.Clamp(retryAfter, 15, 600);
                }
                else if (ticketResp.StatusCode == System.Net.HttpStatusCode.Unauthorized)
                {
                    ticketUnauthorized = true;
                }
            }
            catch { }

            if (ticketLockoutSec > 0)
            {
                BridgeConfig.ConnectionStatus = $"Locked out (retry in {ticketLockoutSec}s)";
                BridgeConfig.Log($"Locked out by server (HTTP 429). Backing off for {ticketLockoutSec}s...");
                try { await Task.Delay(TimeSpan.FromSeconds(ticketLockoutSec), ct); }
                catch (OperationCanceledException) { break; }
                continue;
            }
            if (ticketUnauthorized)
            {
                BridgeConfig.ConnectionStatus = "Invalid device credential";
                BridgeConfig.Log("Device credential rejected (HTTP 401). Re-pair in Settings if revoked.");
                try { await Task.Delay(TimeSpan.FromSeconds(30), ct); }
                catch (OperationCanceledException) { break; }
                continue;
            }

            var uri = !string.IsNullOrEmpty(wsTicket)
                ? new Uri($"{wsBase}/ws/device?ticket={Uri.EscapeDataString(wsTicket)}&device_name={Uri.EscapeDataString(deviceName)}")
                : new Uri($"{wsBase}/ws/device?device_name={Uri.EscapeDataString(deviceName)}");

            using var ws = new ClientWebSocket();
            ws.Options.KeepAliveInterval = TimeSpan.FromSeconds(25);
            if (string.IsNullOrEmpty(wsTicket))
            {
                ws.Options.SetRequestHeader("Authorization", $"Bearer {deviceSecret}");
                ws.Options.SetRequestHeader("X-Custroll-Device-Secret", deviceSecret);
            }

            _lockoutBackoffSec = 0;
            _revokedStop = false;
            try
            {
                BridgeConfig.ConnectionStatus = "Connecting...";
                BridgeConfig.Log($"Connecting to {wsBase}/ws/device ...");
                await ws.ConnectAsync(uri, ct);
                _activeWs = ws;

                backoffSec = 2;
                _serverRestarting = false;
                _requestedReconnectDelaySec = 2;
                BridgeConfig.ConnectionStatus = "Connected";
                BridgeConfig.Log("Connected to bridge server.");

                var (w, h) = NativeWin32.GetPrimaryScreenSize();
                var hello = new JsonObject
                {
                    ["type"] = "hello",
                    ["device_name"] = deviceName,
                    ["platform"] = "windows",
                    ["android_version"] = $"Windows {Environment.OSVersion.Version.Major}.{Environment.OSVersion.Version.Build}",
                    ["screen_width"] = w,
                    ["screen_height"] = h
                };
                await SendJsonAsync(ws, hello.ToJsonString(), ct);
                _ = AppSettingsManager.FetchSettingsAsync();

                await ReceiveLoopAsync(ws, ct);
            }
            catch (OperationCanceledException)
            {
                break;
            }
            catch (Exception ex)
            {
                if (_serverRestarting)
                {
                    backoffSec = Math.Clamp(_requestedReconnectDelaySec, 1, 2);
                    BridgeConfig.ConnectionStatus = "Reconnecting (server update)...";
                    BridgeConfig.Log("Waiting for server restart to finish...");
                }
                else
                {
                    BridgeConfig.ConnectionStatus = $"Error: {ex.Message}";
                    BridgeConfig.Log($"Connection error: {ex.Message}");
                }
            }
            finally
            {
                if (_activeWs == ws) _activeWs = null;
            }

            if (ct.IsCancellationRequested || _revokedStop)
            {
                if (_revokedStop)
                {
                    BridgeConfig.IsBridgeRunning = false;
                    BridgeConfig.NotifyListeners();
                }
                break;
            }
            if (_lockoutBackoffSec > 0)
            {
                int waitSec = Math.Clamp(_lockoutBackoffSec, 15, 600);
                BridgeConfig.ConnectionStatus = $"Locked out (retry in {waitSec}s)";
                BridgeConfig.Log($"Locked out — backing off for {waitSec}s...");
                try { await Task.Delay(TimeSpan.FromSeconds(waitSec), ct); }
                catch (OperationCanceledException) { break; }
                continue;
            }
            if (_serverRestarting)
            {
                backoffSec = Math.Clamp(_requestedReconnectDelaySec, 1, 2);
                BridgeConfig.ConnectionStatus = "Reconnecting (server update)...";
                BridgeConfig.Log($"Server updated — reconnecting in {backoffSec}s...");
            }
            else
            {
                BridgeConfig.ConnectionStatus = $"Reconnecting in {backoffSec}s...";
                BridgeConfig.Log($"Reconnecting in {backoffSec}s...");
            }
            try { await Task.Delay(TimeSpan.FromSeconds(backoffSec), ct); }
            catch (OperationCanceledException) { break; }
            if (!_serverRestarting)
                backoffSec = Math.Min(15, backoffSec * 2);
        }
    }

    private async Task ReceiveLoopAsync(ClientWebSocket ws, CancellationToken ct)
    {
        var buffer = new byte[64 * 1024];
        while (ws.State == WebSocketState.Open && !ct.IsCancellationRequested)
        {
            using var ms = new MemoryStream();
            WebSocketReceiveResult result;
            do
            {
                result = await ws.ReceiveAsync(buffer, ct);
                if (result.MessageType == WebSocketMessageType.Close)
                {
                    int closeCode = (int?)result.CloseStatus ?? 0;
                    if (closeCode == 4029)
                    {
                        if (_lockoutBackoffSec <= 0) _lockoutBackoffSec = 60;
                        BridgeConfig.ConnectionStatus = $"Locked out (retry in {_lockoutBackoffSec}s)";
                        BridgeConfig.Log($"Locked out ({closeCode} {result.CloseStatusDescription}); backing off...");
                    }
                    else if (closeCode == 4003)
                    {
                        _revokedStop = true;
                        BridgeConfig.ConnectionStatus = "Device revoked — re-pair in Settings";
                        BridgeConfig.Log($"Device revoked ({closeCode} {result.CloseStatusDescription}). Auto-reconnect stopped; re-pair in Settings.");
                    }
                    else if (closeCode == 1012 || _serverRestarting)
                    {
                        _serverRestarting = true;
                        BridgeConfig.ConnectionStatus = "Reconnecting (server update)...";
                        BridgeConfig.Log($"Server restarting ({closeCode} {result.CloseStatusDescription}); reconnecting automatically...");
                    }
                    else
                    {
                        BridgeConfig.ConnectionStatus = $"Disconnected ({closeCode})";
                        BridgeConfig.Log($"Closed: {result.CloseStatus} {result.CloseStatusDescription}");
                    }
                    return;
                }
                ms.Write(buffer, 0, result.Count);
            } while (!result.EndOfMessage);

            if (result.MessageType != WebSocketMessageType.Text) continue;
            var raw = Encoding.UTF8.GetString(ms.ToArray());

            // Dispatch on background thread so long commands (like incoming_call) don't block ping/cancel_call!
            _ = Task.Run(async () => await HandleMessageAsync(ws, raw, ct), ct);
        }
    }

    private async Task HandleMessageAsync(ClientWebSocket ws, string raw, CancellationToken ct)
    {
        try
        {
            using var doc = JsonDocument.Parse(raw);
            var root = doc.RootElement;
            var type = root.TryGetProperty("type", out var tEl) ? tEl.GetString() : "";
            if (type == "ping")
            {
                await SendJsonAsync(ws, "{\"type\":\"pong\"}", ct);
                return;
            }
            if (type == "two_factor_request")
            {
                TwoFactorManager.HandleIncomingRequest(root.Clone());
                return;
            }
            if (type == "two_factor_cancel")
            {
                var cid = root.TryGetProperty("challenge_id", out var cidEl) ? cidEl.GetString() ?? "" : "";
                TwoFactorManager.HandleIncomingCancel(cid);
                return;
            }
            if (type == "settings_updated")
            {
                if (root.TryGetProperty("auto_update_enabled", out var aEl) &&
                    (aEl.ValueKind == JsonValueKind.True || aEl.ValueKind == JsonValueKind.False))
                {
                    BridgeConfig.SetAutoUpdateEnabled(aEl.GetBoolean());
                }
                if (root.TryGetProperty("hide_sensitive", out var hEl) &&
                    (hEl.ValueKind == JsonValueKind.True || hEl.ValueKind == JsonValueKind.False))
                {
                    BridgeConfig.SetHideSensitiveEnabled(hEl.GetBoolean());
                }
                return;
            }
            if (type == "server_restarting")
            {
                int delayMs = root.TryGetProperty("reconnect_delay_ms", out var dEl) && dEl.TryGetInt32(out var ms) ? ms : 1500;
                _serverRestarting = true;
                _requestedReconnectDelaySec = Math.Clamp((delayMs + 999) / 1000, 1, 5);
                BridgeConfig.SetAgentControlling(false);
                BridgeConfig.ConnectionStatus = "Reconnecting (server update)...";
                BridgeConfig.Log("Server is updating and restarting — reconnecting automatically...");
                return;
            }
            if (type == "server_updated")
            {
                string updateId = root.TryGetProperty("update_id", out var uEl) ? (uEl.GetString() ?? "").Trim() : "";
                string version = root.TryGetProperty("version", out var vEl) ? (vEl.GetString() ?? "").Trim() : "";
                string summary = root.TryGetProperty("summary", out var sEl) ? (sEl.GetString() ?? "").Trim() : "Server updated.";
                if (string.IsNullOrEmpty(updateId) || !string.Equals(updateId, BridgeConfig.GetLastSeenServerUpdateId(), StringComparison.Ordinal))
                {
                    if (!string.IsNullOrEmpty(updateId))
                        BridgeConfig.SetLastSeenServerUpdateId(updateId);
                    BridgeConfig.Log($"Server updated to v{version}: {summary}");
                    try { BridgeConfig.OnServerUpdated?.Invoke(version, summary); } catch { }
                }
                return;
            }
            if (type == "auth_error")
            {
                string errCode = root.TryGetProperty("code", out var ecEl) ? (ecEl.GetString() ?? "") : "";
                if (errCode == "locked_out")
                {
                    int retryAfter = root.TryGetProperty("retry_after_seconds", out var raEl) && raEl.TryGetInt32(out var rSec) ? rSec : 60;
                    _lockoutBackoffSec = Math.Clamp(retryAfter, 15, 600);
                    BridgeConfig.ConnectionStatus = $"Locked out (retry in {_lockoutBackoffSec}s)";
                    BridgeConfig.Log(root.TryGetProperty("message", out var mEl) ? (mEl.GetString() ?? "Locked out.") : "Locked out by server.");
                }
                return;
            }
            if (type == "agent_control_state")
            {
                bool active = root.TryGetProperty("active", out var aEl) && aEl.ValueKind == JsonValueKind.True;
                string cmd = root.TryGetProperty("command", out var cEl) ? (cEl.GetString() ?? "") : "";
                string ag = root.TryGetProperty("agent_name", out var agEl) ? (agEl.GetString() ?? "") : "";
                string label = !string.IsNullOrWhiteSpace(ag) ? $"{ag} ({cmd})" : cmd;
                BridgeConfig.SetAgentControlling(active, label);
                return;
            }
            if (type != "command") return;

            var reqId = root.TryGetProperty("id", out var idEl) ? idEl.GetString() ?? "" : "";
            var command = root.TryGetProperty("command", out var cmdEl) ? cmdEl.GetString() ?? "" : "";
            JsonElement paramsEl = root.TryGetProperty("params", out var pEl) ? pEl.Clone() : default;

            BridgeConfig.Log($"CMD: {command}");
            AuditLogManager.AppendLocal(command);
            var resultObj = _controller.HandleCommand(command, paramsEl);
            resultObj["id"] = reqId;
            await SendJsonAsync(ws, resultObj.ToJsonString(), ct);
        }
        catch (Exception ex)
        {
            BridgeConfig.Log($"Message error: {ex.Message}");
        }
    }

    private async Task SendJsonAsync(ClientWebSocket ws, string json, CancellationToken ct)
    {
        var bytes = Encoding.UTF8.GetBytes(json);
        await _sendLock.WaitAsync(ct);
        try
        {
            if (ws.State == WebSocketState.Open)
                await ws.SendAsync(bytes, WebSocketMessageType.Text, true, ct);
        }
        finally
        {
            _sendLock.Release();
        }
    }

    public void Dispose()
    {
        Stop();
        _sendLock.Dispose();
    }
}
