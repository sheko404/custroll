using System.Diagnostics;
using System.Drawing;
using System.Drawing.Imaging;
using System.Net.Http;
using System.Net.NetworkInformation;
using System.Text.Json;
using System.Text.Json.Nodes;
using System.Windows.Automation;

namespace Custroll.Windows;

/// <summary>
/// Full 1:1 Windows port of Android BridgeAccessibilityService (v3.7.0):
/// handles every single Custroll command over WebSocket JSON-RPC.
/// </summary>
public sealed class WindowsBridgeController : IDisposable
{
    private static readonly HttpClient Http = new() { Timeout = TimeSpan.FromSeconds(45) };
    private static readonly ImageCodecInfo JpegCodec = ImageCodecInfo.GetImageEncoders().First(c => c.MimeType == "image/jpeg");

    private volatile Dictionary<int, IndexedNode> _lastNodes = new();
    private volatile Dictionary<string, IndexedNode> _lastNodesByKey = new(StringComparer.Ordinal);
    private volatile ScreenSnapshot? _lastSnapshot;
    private volatile string _lastWindowSig = "";
    private long _lastSnapshotMs;
    private volatile string _lastScreenHash = "";
    private volatile string _lastSnapshotFgPkg = "";

    private long _screenVersion;
    private long _treeGeneration;
    private long _lastEventTimeMs = DateTimeOffset.UtcNow.ToUnixTimeMilliseconds();
    private bool _uiaSubscribed;

    // 60-second Start Menu shortcut cache so /api/packages responds in ~3ms
    private readonly object _pkgCacheLock = new();
    private List<(string Path, string Name)> _cachedShortcuts = new();
    private long _pkgCacheMs;

    public WindowsBridgeController()
    {
        StartUiaMonitor();
    }

    private void StartUiaMonitor()
    {
        try
        {
            // IMPORTANT: Use TreeScope.Children (NOT TreeScope.Subtree!) on RootElement so we never
            // induce global UIA cross-process lock contention across every process on the desktop.
            Automation.AddAutomationEventHandler(
                WindowPattern.WindowOpenedEvent,
                AutomationElement.RootElement,
                TreeScope.Children,
                OnWindowOpened);
            _uiaSubscribed = true;
        }
        catch { }
    }

    private void OnWindowOpened(object sender, AutomationEventArgs e)
    {
        Interlocked.Exchange(ref _lastEventTimeMs, DateTimeOffset.UtcNow.ToUnixTimeMilliseconds());
        Interlocked.Increment(ref _screenVersion);
        try
        {
            if (sender is AutomationElement el)
            {
                var cur = el.Current;
                var cls = cur.ClassName ?? "";
                var name = UiTreeParser.CleanText(cur.Name);
                int pid = cur.ProcessId;
                string proc = "unknown";
                try { using var p = Process.GetProcessById(pid); proc = p.ProcessName; } catch { }

                // Capture Windows toast notifications (ShellExperienceHost / Windows.UI.Core.CoreWindow notification)
                if (cls.Contains("Toast", StringComparison.OrdinalIgnoreCase) ||
                    name.Contains("New notification", StringComparison.OrdinalIgnoreCase) ||
                    (string.Equals(proc, "ShellExperienceHost", StringComparison.OrdinalIgnoreCase) && !string.IsNullOrEmpty(name)))
                {
                    NotificationStore.RecordNotification(proc, "Notification", name, source: "uia_events");
                }
                else if (cls.Contains("Tooltip", StringComparison.OrdinalIgnoreCase) && !string.IsNullOrEmpty(name))
                {
                    NotificationStore.RecordToast(proc, name);
                }
            }
        }
        catch { }
    }

    public void Dispose()
    {
        if (_uiaSubscribed)
        {
            try { Automation.RemoveAllEventHandlers(); } catch { }
            _uiaSubscribed = false;
        }
    }

    private static JsonObject OkJson(JsonObject data) => new()
    {
        ["ok"] = true,
        ["data"] = data
    };

    private static JsonObject ErrorJson(string code, string message, string hint = "", JsonObject? extra = null)
    {
        var err = new JsonObject
        {
            ["code"] = code,
            ["message"] = message
        };
        if (!string.IsNullOrEmpty(hint)) err["hint"] = hint;
        var res = new JsonObject
        {
            ["ok"] = false,
            ["error"] = err
        };
        if (extra != null) res["data"] = extra;
        return res;
    }

    private static HashSet<string> ParseExcludePackages(JsonElement p)
    {
        var raw = OptString(p, "exclude_packages").Trim();
        if (string.IsNullOrEmpty(raw)) return new HashSet<string>(StringComparer.OrdinalIgnoreCase);
        return raw.Split(',', StringSplitOptions.RemoveEmptyEntries | StringSplitOptions.TrimEntries)
                  .ToHashSet(StringComparer.OrdinalIgnoreCase);
    }

    private ScreenSnapshot CaptureSnapshot(
        bool full = false,
        string filter = "",
        HashSet<string>? excludes = null,
        bool bumpGeneration = false,
        bool foregroundOnly = false,
        int maxNodes = 320,
        int fgBudgetMs = 350,
        int reuseIfFreshMs = 0,
        bool? hideSensitive = null)
    {
        bool hide = hideSensitive ?? BridgeConfig.GetHideSensitiveEnabled();
        var (w, h) = NativeWin32.GetPrimaryScreenSize();
        long nowMs = DateTimeOffset.UtcNow.ToUnixTimeMilliseconds();
        var cached = _lastSnapshot;
        if (reuseIfFreshMs > 0 && cached != null && !bumpGeneration && !full &&
            hide == BridgeConfig.GetHideSensitiveEnabled() &&
            string.IsNullOrEmpty(filter) && (excludes == null || excludes.Count == 0) &&
            (nowMs - Interlocked.Read(ref _lastSnapshotMs)) <= reuseIfFreshMs)
        {
            var (_, curSig, _) = UiTreeParser.FastWindowSummary(w, h);
            if (curSig == _lastWindowSig) return cached;
        }

        var snap = UiTreeParser.ParseAllWindows(w, h, full, filter, excludes, foregroundOnly, maxNodes, fgBudgetMs, hide);
        if (snap.ScreenHash != _lastScreenHash)
        {
            _lastScreenHash = snap.ScreenHash;
            Interlocked.Increment(ref _screenVersion);
            Interlocked.Exchange(ref _lastEventTimeMs, nowMs);
        }
        if (string.IsNullOrEmpty(filter) && (excludes == null || excludes.Count == 0))
        {
            _lastSnapshot = snap;
            Interlocked.Exchange(ref _lastSnapshotMs, nowMs);
            var (_, sig, _) = UiTreeParser.FastWindowSummary(w, h);
            _lastWindowSig = sig;
        }
        if (bumpGeneration && (snap.Windows.Count > 0 || snap.Nodes.Count > 0))
        {
            Interlocked.Increment(ref _treeGeneration);
            _lastNodes = snap.Nodes.ToDictionary(n => n.Id);
            _lastNodesByKey = snap.Nodes.GroupBy(n => n.Key).ToDictionary(g => g.Key, g => g.First(), StringComparer.Ordinal);
            if (!string.IsNullOrEmpty(snap.ForegroundPackage) && snap.ForegroundPackage != "unknown")
                _lastSnapshotFgPkg = snap.ForegroundPackage;
        }
        return snap;
    }

    private (long? CheckedGen, JsonObject? Error) CheckTreeGeneration(JsonElement p)
    {
        JsonElement rawEl = default;
        bool hasParam = p.ValueKind == JsonValueKind.Object && p.TryGetProperty("tree_generation", out rawEl);
        bool isNull = !hasParam || rawEl.ValueKind == JsonValueKind.Null;
        long curGen = Interlocked.Read(ref _treeGeneration);
        string liveFg = (hasParam && !isNull) ? UiTreeParser.GetForegroundPackage() : "";

        var verdict = TreeGuard.CheckGeneration(hasParam, isNull, rawEl, curGen, _lastSnapshotFgPkg, liveFg);
        return verdict switch
        {
            GenerationCheckResult.NotRequested => (null, null),
            GenerationCheckResult.Valid v => (v.CheckedGeneration, null),
            GenerationCheckResult.InvalidParam inv => (null, ErrorJson("invalid_params", inv.Message, "Pass an integer tree_generation from GET /api/screen or GET /api/find.")),
            GenerationCheckResult.Stale st => HandleStale(st, liveFg),
            _ => (null, null)
        };
    }

    private (long?, JsonObject?) HandleStale(GenerationCheckResult.Stale st, string liveFg)
    {
        long reportedCur = st.CurrentGeneration;
        if (st.BumpedDueToForegroundChange)
        {
            reportedCur = Interlocked.Increment(ref _treeGeneration);
            if (!string.IsNullOrEmpty(liveFg) && liveFg != "unknown")
                _lastSnapshotFgPkg = liveFg;
        }
        return (null, ErrorJson(
            st.Code,
            $"tree_generation {st.RequestedGeneration} is stale; current is {reportedCur}.",
            st.Hint,
            new JsonObject { ["current_tree_generation"] = reportedCur }
        ));
    }

    private void AttachGenerationMeta(JsonObject data, long? checkedGen)
    {
        data["tree_generation"] = Interlocked.Read(ref _treeGeneration);
        if (checkedGen.HasValue) data["tree_generation_checked"] = checkedGen.Value;
    }

    private void AttachDeliveryVerdict(
        JsonObject data,
        ScreenSnapshot beforeSnap,
        long beforeVer,
        bool usedGestureOnly,
        bool fallbackUsed = false,
        int settleMs = 80,
        int? tapX = null,
        int? tapY = null)
    {
        if (settleMs > 0) Thread.Sleep(settleMs);
        var (_, screenH) = NativeWin32.GetPrimaryScreenSize();
        var afterSnap = CaptureSnapshot(bumpGeneration: false, foregroundOnly: true, maxNodes: 180, fgBudgetMs: 180);
        long afterVer = Interlocked.Read(ref _screenVersion);
        bool treeChanged = afterSnap.ScreenHash != beforeSnap.ScreenHash;
        bool appChanged = afterSnap.AppHash != beforeSnap.AppHash ||
                          !string.Equals(afterSnap.ForegroundPackage, beforeSnap.ForegroundPackage, StringComparison.OrdinalIgnoreCase);
        bool eventFired = afterVer != beforeVer;

        var changedWins = new JsonArray();
        var allPkgs = beforeSnap.WindowHashes.Keys.Union(afterSnap.WindowHashes.Keys, StringComparer.OrdinalIgnoreCase);
        foreach (var pkg in allPkgs)
        {
            beforeSnap.WindowHashes.TryGetValue(pkg, out var bHash);
            afterSnap.WindowHashes.TryGetValue(pkg, out var aHash);
            if (bHash != aHash) changedWins.Add(pkg);
        }

        var hitWins = afterSnap.Windows.Select(w => new WindowHitInfo(
            w.PackageName, w.Type, w.Title, w.Left, w.Top, w.Right, w.Bottom, w.Active)).ToList();

        var verdict = TreeGuard.ComputeDeliveryVerdict(
            injected: true,
            usedGestureOnly: usedGestureOnly,
            treeChanged: treeChanged,
            appChanged: appChanged,
            eventFired: eventFired,
            afterWindows: hitWins,
            foregroundPackage: afterSnap.ForegroundPackage,
            screenH: screenH,
            tapX: tapX,
            tapY: tapY
        );

        if (appChanged)
        {
            Interlocked.Increment(ref _treeGeneration);
            if (!string.IsNullOrEmpty(afterSnap.ForegroundPackage) && afterSnap.ForegroundPackage != "unknown")
                _lastSnapshotFgPkg = afterSnap.ForegroundPackage;
        }

        data["injected"] = verdict.Injected;
        data["delivered"] = verdict.Delivered;
        data["changed"] = verdict.Changed;
        data["fallback_used"] = fallbackUsed;
        data["screen_hash_before"] = beforeSnap.ScreenHash;
        data["screen_hash"] = afterSnap.ScreenHash;
        data["screen_version"] = afterVer;
        data["tree_generation"] = Interlocked.Read(ref _treeGeneration);
        data["screen_changed"] = treeChanged;
        data["tree_changed"] = treeChanged;
        data["app_changed"] = appChanged;
        data["effect"] = verdict.Effect;
        data["changed_windows"] = changedWins;
        data["event_fired"] = eventFired;
        data["ime_up"] = afterSnap.ImeUp;
        data["foreground_package"] = afterSnap.ForegroundPackage;
        if (afterSnap.FocusedNode != null)
            data["focused_node"] = afterSnap.FocusedNode.ToJson();
        if (verdict.PossiblyBlocked && verdict.BlockedBy != null)
        {
            data["possibly_blocked"] = true;
            data["blocked_by"] = verdict.BlockedBy;
            data["reason"] = "window_obscured_or_touch_protected";
        }
    }

    private void AttachOptionalThumbnail(JsonElement p, JsonObject data, int? markerX = null, int? markerY = null)
    {
        if (!OptBool(p, "thumbnail", false)) return;
        double scale = Math.Clamp(OptDouble(p, "thumbnail_scale", 0.35), 0.1, 0.9);
        int quality = Math.Clamp(OptInt(p, "thumbnail_quality", 55), 10, 95);
        var reqObj = new JsonObject
        {
            ["scale"] = scale,
            ["quality"] = quality,
            ["format"] = "jpeg",
            ["grid"] = OptBool(p, "thumbnail_grid", false)
        };
        if (markerX.HasValue && markerY.HasValue)
        {
            reqObj["marker_x"] = markerX.Value;
            reqObj["marker_y"] = markerY.Value;
        }
        using var doc = JsonDocument.Parse(reqObj.ToJsonString());
        var shot = CmdScreenshot(doc.RootElement);
        if (shot["ok"]?.GetValue<bool>() == true && shot["data"] is JsonObject d)
            data["thumbnail"] = d.DeepClone();
        else if (shot["error"] != null)
            data["thumbnail_error"] = shot["error"]!.DeepClone();
    }

    public JsonObject HandleCommand(string command, JsonElement paramsEl)
    {
        try
        {
            return command switch
            {
                "get_tree" => CmdGetTree(paramsEl),
                "screen" => CmdScreen(paramsEl),
                "find" => CmdFind(paramsEl),
                "state" => CmdState(),
                "about" => CmdAbout(),
                "packages" => CmdPackages(paramsEl),
                "wait" => CmdWait(paramsEl),
                "screenshot" => CmdScreenshot(paramsEl),
                "click" => CmdClick(paramsEl),
                "tap" => CmdTap(paramsEl),
                "type" => CmdType(paramsEl),
                "clipboard_set" => CmdClipboardSet(paramsEl),
                "clipboard_get" => CmdClipboardGet(),
                "clipboard_clear" => CmdClipboardClear(),
                "paste" => CmdPaste(paramsEl),
                "swipe" => CmdSwipe(paramsEl),
                "scroll_until" => CmdScrollUntil(paramsEl),
                "action" => CmdAction(paramsEl),
                "key" => CmdKey(paramsEl),
                "reset" => CmdReset(),
                "force_stop" => CmdForceStop(paramsEl),
                "launch" => CmdLaunch(paramsEl),
                "open_file" => CmdOpenFile(paramsEl),
                "open_url" => CmdOpenUrl(paramsEl),
                "receive_file" => CmdReceiveFile(paramsEl),
                "list_files" => CmdListFiles(paramsEl),
                "pull_file" => CmdPullFile(paramsEl),
                "notifications" => CmdNotifications(paramsEl),
                "toasts" => CmdToasts(paramsEl),
                "device_info" => CmdDeviceInfo(),
                "incoming_call" => CmdIncomingCall(paramsEl),
                "cancel_call" => CmdCancelCall(paramsEl),
                "hold_and_drag" => CmdHoldAndDrag(paramsEl),
                "gesture" => CmdGesture(paramsEl),
                "batch" => CmdBatch(paramsEl),
                _ => ErrorJson("invalid_params", $"Unknown command: {command}", "Check /agent-guide for supported commands.")
            };
        }
        catch (Exception ex)
        {
            return ErrorJson("internal_error", $"Exception in {command}: {ex.Message}");
        }
    }

    // =========================================================================
    // Observation & Discovery
    // =========================================================================
    private JsonObject CmdGetTree(JsonElement p)
    {
        var (w, h) = NativeWin32.GetPrimaryScreenSize();
        bool hideSensitive = OptBool(p, "hide_sensitive", BridgeConfig.GetHideSensitiveEnabled());
        var snap = CaptureSnapshot(OptBool(p, "full", false), OptString(p, "filter"), ParseExcludePackages(p), bumpGeneration: true, hideSensitive: hideSensitive);
        if (snap.Windows.Count == 0 && snap.Nodes.Count == 0)
            return ErrorJson("no_window", "No active window available.", "Retry or use GET /api/screenshot.");

        var nodesArr = new JsonArray();
        foreach (var n in snap.Nodes) nodesArr.Add(n.ToJson(hideSensitive));
        var winsArr = new JsonArray();
        foreach (var win in snap.Windows) winsArr.Add(win.ToJson());

        var d = new JsonObject
        {
            ["package"] = snap.ForegroundPackage,
            ["foreground_package"] = snap.ForegroundPackage,
            ["ime_up"] = false,
            ["screen_width"] = w,
            ["screen_height"] = h,
            ["rotation"] = 0,
            ["screen_hash"] = snap.ScreenHash,
            ["app_hash"] = snap.AppHash,
            ["screen_version"] = Interlocked.Read(ref _screenVersion),
            ["tree_generation"] = Interlocked.Read(ref _treeGeneration),
            ["accessibility_engine"] = snap.AccessibilityEngine,
            ["accessibility_coverage"] = snap.AccessibilityCoverage,
            ["windows"] = winsArr,
            ["nodes"] = nodesArr
        };
        if (!string.IsNullOrEmpty(snap.FallbackRecommended))
        {
            d["fallback_recommended"] = snap.FallbackRecommended;
            d["fallback_hint"] = "Foreground window has sparse accessibility nodes (canvas/game/remote app). Fall back to GET /api/screenshot and POST /api/tap.";
        }
        return OkJson(d);
    }

    private JsonObject CmdScreen(JsonElement p)
    {
        var (w, h) = NativeWin32.GetPrimaryScreenSize();
        bool hideSensitive = OptBool(p, "hide_sensitive", BridgeConfig.GetHideSensitiveEnabled());
        var snap = CaptureSnapshot(OptBool(p, "full", false), OptString(p, "filter"), ParseExcludePackages(p), bumpGeneration: true, hideSensitive: hideSensitive);
        if (snap.Windows.Count == 0 && snap.Nodes.Count == 0)
            return ErrorJson("no_window", "No active window available.", "Retry or use GET /api/screenshot.");

        var nodesArr = new JsonArray();
        foreach (var n in snap.Nodes) nodesArr.Add(n.ToJson(hideSensitive));
        var winsArr = new JsonArray();
        foreach (var win in snap.Windows) winsArr.Add(win.ToJson());

        var d = new JsonObject
        {
            ["foreground_package"] = snap.ForegroundPackage,
            ["keyguard_locked"] = NativeWin32.IsWorkstationLocked(),
            ["screen_interactive"] = !NativeWin32.IsWorkstationLocked(),
            ["ime_up"] = false,
            ["screen_width"] = w,
            ["screen_height"] = h,
            ["rotation"] = 0,
            ["screen_hash"] = snap.ScreenHash,
            ["app_hash"] = snap.AppHash,
            ["screen_version"] = Interlocked.Read(ref _screenVersion),
            ["tree_generation"] = Interlocked.Read(ref _treeGeneration),
            ["accessibility_engine"] = snap.AccessibilityEngine,
            ["accessibility_coverage"] = snap.AccessibilityCoverage,
            ["windows"] = winsArr,
            ["nodes"] = nodesArr
        };
        if (!string.IsNullOrEmpty(snap.FallbackRecommended))
        {
            d["fallback_recommended"] = snap.FallbackRecommended;
            d["fallback_hint"] = "Foreground window has sparse accessibility nodes (canvas/game/remote app). Fall back to GET /api/screenshot and POST /api/tap.";
        }
        if (snap.FocusedNode != null) d["focused_node"] = snap.FocusedNode.ToJson(hideSensitive);
        return OkJson(d);
    }

    private JsonObject CmdFind(JsonElement p)
    {
        var query = UiTreeParser.CleanText(OptString(p, "text"));
        if (string.IsNullOrEmpty(query)) return ErrorJson("invalid_params", "'text' query parameter is required.");
        bool exact = OptBool(p, "exact", false);
        var filter = OptString(p, "filter");
        var pkgFilter = OptString(p, "package").Trim().ToLowerInvariant();
        bool hideSensitive = OptBool(p, "hide_sensitive", BridgeConfig.GetHideSensitiveEnabled());
        var snap = CaptureSnapshot(filter: filter, excludes: ParseExcludePackages(p), bumpGeneration: true, hideSensitive: hideSensitive);

        var matched = snap.Nodes.Where(n =>
        {
            bool pkgOk = string.IsNullOrEmpty(pkgFilter) ||
                         n.PackageName.Equals(pkgFilter, StringComparison.OrdinalIgnoreCase) ||
                         n.PackageName.Contains(pkgFilter, StringComparison.OrdinalIgnoreCase);
            bool textOk = exact
                ? n.Text.Equals(query, StringComparison.OrdinalIgnoreCase) || n.Desc.Equals(query, StringComparison.OrdinalIgnoreCase)
                : n.Text.Contains(query, StringComparison.OrdinalIgnoreCase) ||
                  n.Desc.Contains(query, StringComparison.OrdinalIgnoreCase) ||
                  n.Hint.Contains(query, StringComparison.OrdinalIgnoreCase);
            return pkgOk && textOk;
        }).OrderBy(n => n.PackageName.Equals(snap.ForegroundPackage, StringComparison.OrdinalIgnoreCase) && n.WindowType == "application" ? 0 : (n.WindowType == "application" ? 1 : 2))
          .ThenBy(n => n.Id)
          .ToList();

        var arr = new JsonArray();
        foreach (var m in matched) arr.Add(m.ToJson(hideSensitive));
        return OkJson(new JsonObject
        {
            ["query"] = query,
            ["exact"] = exact,
            ["count"] = matched.Count,
            ["tree_generation"] = Interlocked.Read(ref _treeGeneration),
            ["screen_hash"] = snap.ScreenHash,
            ["matches"] = arr
        });
    }

    private JsonObject CmdState()
    {
        var (w, h) = NativeWin32.GetPrimaryScreenSize();
        // Fast path: reuse cached snapshot if window list & foreground haven't changed within 500ms (~2ms!),
        // otherwise run a lightweight foreground-only snapshot (~40-120ms instead of 3500ms!).
        var snap = CaptureSnapshot(bumpGeneration: false, foregroundOnly: true, maxNodes: 140, fgBudgetMs: 130, reuseIfFreshMs: 500);
        var winsArr = new JsonArray();
        foreach (var win in snap.Windows) winsArr.Add(win.ToJson());
        long ageMs = Math.Max(0, DateTimeOffset.UtcNow.ToUnixTimeMilliseconds() - Interlocked.Read(ref _lastEventTimeMs));
        return OkJson(new JsonObject
        {
            ["foreground_package"] = snap.ForegroundPackage,
            ["keyguard_locked"] = NativeWin32.IsWorkstationLocked(),
            ["screen_interactive"] = !NativeWin32.IsWorkstationLocked(),
            ["ime_up"] = false,
            ["screen_width"] = w,
            ["screen_height"] = h,
            ["rotation"] = 0,
            ["screen_hash"] = snap.ScreenHash,
            ["app_hash"] = snap.AppHash,
            ["screen_version"] = Interlocked.Read(ref _screenVersion),
            ["tree_generation"] = Interlocked.Read(ref _treeGeneration),
            ["last_event_age_ms"] = ageMs,
            ["windows"] = winsArr
        });
    }

    private JsonObject CmdAbout()
    {
        var (w, h) = NativeWin32.GetPrimaryScreenSize();
        return OkJson(new JsonObject
        {
            ["app"] = "Custroll Windows",
            ["platform"] = "windows",
            ["version_name"] = BridgeConfig.AppVersion,
            ["version_code"] = BridgeConfig.AppVersionCode,
            ["device_model"] = $"{Environment.MachineName} ({Environment.OSVersion.VersionString})",
            ["android_version"] = $"Windows {Environment.OSVersion.Version.Major}.{Environment.OSVersion.Version.Build}",
            ["sdk_int"] = Environment.OSVersion.Version.Build,
            ["screen_width"] = w,
            ["screen_height"] = h,
            ["density_dpi"] = NativeWin32.GetSystemDpi(),
            ["rotation"] = 0,
            ["coordinate_system"] = "raw_device_pixels_origin_top_left_current_rotation_unscaled",
            ["capabilities"] = new JsonArray(
                "structured_error_envelope",
                "multi_window_tree",
                "stable_element_keys",
                "tree_generation_staleness_check",
                "find_and_click_by_text",
                "bidi_control_stripping",
                "delivery_verdict_injected_changed_effect_app_hash",
                "wait_idle_text_text_gone_screen_change_package",
                "text_verified_fallback_clipboard_unicode",
                "clipboard_write_clear_honest_read",
                "batch_ops",
                "scroll_extent_and_scroll_until",
                "open_file_action_view",
                "finger_gestures_hold_and_drag",
                "screenshot_scale_factors_region",
                "window_filter_app_exclude_packages",
                "notifications_and_toasts_reader",
                "wait_notification_and_toast",
                "open_url_deep_links",
                "two_way_file_relay_list_and_pull",
                "inline_action_thumbnails",
                "device_telemetry",
                "tray_disconnect_kill_switch",
                "agent_incoming_call_audio_and_tts",
                "nvda_hybrid_uia3_msaa_tree",
                "chromium_electron_a11y_wakeup",
                "automatic_screenshot_mouse_fallback",
                "background_update_notifications",
                "background_whatsapp_style_calls"
            )
        });
    }

    private JsonObject CmdPackages(JsonElement p)
    {
        var q = OptString(p, "q").Trim().ToLowerInvariant();
        var seen = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
        var arr = new JsonArray();

        void addPkg(string pkg, string label)
        {
            if (arr.Count >= 300) return;
            if (!string.IsNullOrEmpty(q) &&
                !pkg.Contains(q, StringComparison.OrdinalIgnoreCase) &&
                !label.Contains(q, StringComparison.OrdinalIgnoreCase))
                return;
            if (!seen.Add(pkg)) return;
            arr.Add(new JsonObject { ["package"] = pkg, ["label"] = label, ["launchable"] = true });
        }

        // Running GUI processes
        foreach (var proc in Process.GetProcesses())
        {
            try
            {
                if (!string.IsNullOrEmpty(proc.MainWindowTitle))
                    addPkg(proc.ProcessName, proc.MainWindowTitle);
            }
            catch { }
        }

        // Start Menu shortcuts (.lnk) cached for 60s
        List<(string Path, string Name)> shortcuts;
        long nowMs = DateTimeOffset.UtcNow.ToUnixTimeMilliseconds();
        lock (_pkgCacheLock)
        {
            if (_cachedShortcuts.Count == 0 || nowMs - _pkgCacheMs > 60_000)
            {
                var fresh = new List<(string, string)>();
                var startDirs = new[]
                {
                    Environment.GetFolderPath(Environment.SpecialFolder.CommonPrograms),
                    Environment.GetFolderPath(Environment.SpecialFolder.Programs)
                };
                foreach (var dir in startDirs)
                {
                    if (string.IsNullOrEmpty(dir) || !Directory.Exists(dir)) continue;
                    try
                    {
                        foreach (var lnk in Directory.EnumerateFiles(dir, "*.lnk", SearchOption.AllDirectories))
                            fresh.Add((lnk, Path.GetFileNameWithoutExtension(lnk)));
                    }
                    catch { }
                }
                _cachedShortcuts = fresh;
                _pkgCacheMs = nowMs;
            }
            shortcuts = _cachedShortcuts;
        }
        foreach (var (lnk, name) in shortcuts)
        {
            addPkg(lnk, name);
            if (arr.Count >= 300) break;
        }

        return OkJson(new JsonObject { ["count"] = arr.Count, ["packages"] = arr });
    }

    private JsonObject CmdWait(JsonElement p)
    {
        var until = OptString(p, "until", "idle").ToLowerInvariant();
        var value = UiTreeParser.CleanText(OptString(p, "value"));
        var since = OptString(p, "since");
        var pkgFilter = OptString(p, "package").Trim();
        long sinceMsParam = OptLong(p, "since_ms", 0L);
        int timeoutMs = Math.Clamp(OptInt(p, "timeout_ms", 5000), 100, 30000);
        int idleMs = Math.Clamp(OptInt(p, "idle_ms", 500), 100, 5000);

        if (until is "text" or "text_gone" or "package" or "notification" or "toast" && string.IsNullOrEmpty(value))
            return ErrorJson("invalid_params", $"'value' is required when until='{until}'.", "Pass a non-empty 'value' parameter.");

        long startMs = DateTimeOffset.UtcNow.ToUnixTimeMilliseconds();
        long effectiveSince = sinceMsParam > 0 ? sinceMsParam : (startMs - 500L);
        var initialSnap = (until == "screen_change" && string.IsNullOrEmpty(since)) ? CaptureSnapshot() : null;
        string targetSince = string.IsNullOrEmpty(since) ? (initialSnap?.ScreenHash ?? "") : since;

        bool matched = false;
        CapturedNotice? matchedNotice = null;
        var latestSnap = CaptureSnapshot();

        while (DateTimeOffset.UtcNow.ToUnixTimeMilliseconds() - startMs < timeoutMs)
        {
            switch (until)
            {
                case "idle":
                    if (DateTimeOffset.UtcNow.ToUnixTimeMilliseconds() - Interlocked.Read(ref _lastEventTimeMs) >= idleMs)
                    {
                        latestSnap = CaptureSnapshot();
                        matched = true;
                    }
                    break;
                case "text":
                    latestSnap = CaptureSnapshot();
                    if (latestSnap.Nodes.Any(n => n.Text.Contains(value, StringComparison.OrdinalIgnoreCase) || n.Desc.Contains(value, StringComparison.OrdinalIgnoreCase)))
                        matched = true;
                    break;
                case "text_gone":
                    latestSnap = CaptureSnapshot();
                    if (!latestSnap.Nodes.Any(n => n.Text.Contains(value, StringComparison.OrdinalIgnoreCase) || n.Desc.Contains(value, StringComparison.OrdinalIgnoreCase)))
                        matched = true;
                    break;
                case "screen_change":
                    latestSnap = CaptureSnapshot();
                    if (!string.IsNullOrEmpty(targetSince) && latestSnap.ScreenHash != targetSince)
                        matched = true;
                    break;
                case "package":
                    latestSnap = CaptureSnapshot();
                    if (latestSnap.ForegroundPackage.Contains(value, StringComparison.OrdinalIgnoreCase))
                        matched = true;
                    break;
                case "notification":
                    matchedNotice = NotificationStore.QueryNotifications(effectiveSince, pkgFilter, value, 1, OptBool(p, "hide_sensitive", BridgeConfig.GetHideSensitiveEnabled())).FirstOrNull();
                    if (matchedNotice != null) { latestSnap = CaptureSnapshot(); matched = true; }
                    break;
                case "toast":
                    matchedNotice = NotificationStore.QueryToasts(effectiveSince, pkgFilter, value, 1, OptBool(p, "hide_sensitive", BridgeConfig.GetHideSensitiveEnabled())).FirstOrNull();
                    if (matchedNotice != null) { latestSnap = CaptureSnapshot(); matched = true; }
                    break;
                default:
                    return ErrorJson("invalid_params", $"Unsupported wait condition: {until}");
            }
            if (matched) break;
            Thread.Sleep(120);
        }

        long elapsed = DateTimeOffset.UtcNow.ToUnixTimeMilliseconds() - startMs;
        var outData = new JsonObject
        {
            ["until"] = until,
            ["matched"] = matched,
            ["timed_out"] = !matched,
            ["elapsed_ms"] = elapsed,
            ["screen_hash"] = latestSnap.ScreenHash,
            ["app_hash"] = latestSnap.AppHash,
            ["screen_version"] = Interlocked.Read(ref _screenVersion),
            ["tree_generation"] = Interlocked.Read(ref _treeGeneration),
            ["ime_up"] = false,
            ["foreground_package"] = latestSnap.ForegroundPackage
        };
        if (matchedNotice != null) outData["match"] = NoticeToJson(matchedNotice);
        return OkJson(outData);
    }

    private ScreenshotMeta? _lastScreenshotMeta;

    private static int DrawCoordinateGrid(Bitmap bmp, int originRawX, int originRawY, int spanRawW, int spanRawH)
    {
        int w = bmp.Width;
        int h = bmp.Height;
        int step = CoordinateMapper.ChooseGridStep(Math.Min(spanRawW, spanRawH));
        int minorStep = Math.Max(25, step / 2);
        float scaleX = (float)w / Math.Max(1, spanRawW);
        float scaleY = (float)h / Math.Max(1, spanRawH);

        using var g = Graphics.FromImage(bmp);
        g.SmoothingMode = System.Drawing.Drawing2D.SmoothingMode.AntiAlias;
        g.TextRenderingHint = System.Drawing.Text.TextRenderingHint.ClearTypeGridFit;

        using var minorPen = new Pen(Color.FromArgb(55, 56, 189, 248), 1f);
        using var shadowPen = new Pen(Color.FromArgb(120, 0, 0, 0), 2.2f);
        using var majorPen = new Pen(Color.FromArgb(155, 56, 189, 248), 1.1f);
        using var pillBrush = new SolidBrush(Color.FromArgb(205, 10, 15, 28));
        using var whiteBrush = new SolidBrush(Color.White);
        using var interBrush = new SolidBrush(Color.FromArgb(230, 250, 204, 21));
        float fontSize = Math.Clamp(w * 0.014f, 9f, 14f);
        using var font = new Font("Consolas", fontSize, FontStyle.Bold);
        using var smallFont = new Font("Consolas", Math.Max(8f, fontSize * 0.82f), FontStyle.Bold);

        // Minor grid lines
        for (int rx = ((originRawX / minorStep) + 1) * minorStep; rx < originRawX + spanRawW; rx += minorStep)
        {
            if (rx % step == 0) continue;
            float px = (rx - originRawX) * scaleX;
            g.DrawLine(minorPen, px, 0, px, h);
        }
        for (int ry = ((originRawY / minorStep) + 1) * minorStep; ry < originRawY + spanRawH; ry += minorStep)
        {
            if (ry % step == 0) continue;
            float py = (ry - originRawY) * scaleY;
            g.DrawLine(minorPen, 0, py, w, py);
        }

        void DrawPill(string text, float cx, float cy, Font f, Brush b)
        {
            var sz = g.MeasureString(text, f);
            float padX = 4f, padY = 1.5f;
            float left = Math.Clamp(cx - sz.Width / 2f - padX, 2f, Math.Max(2f, w - sz.Width - padX * 2f - 2f));
            float top = Math.Clamp(cy - sz.Height / 2f - padY, 2f, Math.Max(2f, h - sz.Height - padY * 2f - 2f));
            g.FillRectangle(pillBrush, left, top, sz.Width + padX * 2f, sz.Height + padY * 2f);
            g.DrawString(text, f, b, left + padX, top + padY);
        }

        var majorXs = new List<(int Raw, float Px)>();
        for (int rx = ((originRawX / step) + 1) * step; rx < originRawX + spanRawW; rx += step)
        {
            float px = (rx - originRawX) * scaleX;
            g.DrawLine(shadowPen, px, 0, px, h);
            g.DrawLine(majorPen, px, 0, px, h);
            DrawPill(rx.ToString(), px, fontSize + 6f, font, whiteBrush);
            DrawPill(rx.ToString(), px, h - fontSize - 8f, font, whiteBrush);
            majorXs.Add((rx, px));
        }

        var majorYs = new List<(int Raw, float Py)>();
        for (int ry = ((originRawY / step) + 1) * step; ry < originRawY + spanRawH; ry += step)
        {
            float py = (ry - originRawY) * scaleY;
            g.DrawLine(shadowPen, 0, py, w, py);
            g.DrawLine(majorPen, 0, py, w, py);
            var sz = g.MeasureString(ry.ToString(), font);
            DrawPill(ry.ToString(), sz.Width / 2f + 6f, py, font, whiteBrush);
            DrawPill(ry.ToString(), w - sz.Width / 2f - 6f, py, font, whiteBrush);
            majorYs.Add((ry, py));
        }

        for (int xi = 0; xi < majorXs.Count; xi++)
        {
            for (int yi = 0; yi < majorYs.Count; yi++)
            {
                if ((xi + yi) % 2 == 0)
                    DrawPill($"{majorXs[xi].Raw},{majorYs[yi].Raw}", majorXs[xi].Px, majorYs[yi].Py, smallFont, interBrush);
            }
        }
        return step;
    }

    private static void DrawTapMarker(Bitmap bmp, int rawX, int rawY, int originRawX, int originRawY, int spanRawW, int spanRawH)
    {
        float px = ((float)(rawX - originRawX) / Math.Max(1, spanRawW)) * bmp.Width;
        float py = ((float)(rawY - originRawY) / Math.Max(1, spanRawH)) * bmp.Height;
        float r = Math.Clamp(bmp.Width * 0.02f, 8f, 18f);
        using var g = Graphics.FromImage(bmp);
        g.SmoothingMode = System.Drawing.Drawing2D.SmoothingMode.AntiAlias;
        using var outer = new Pen(Color.White, 3.5f);
        using var inner = new Pen(Color.Red, 2f);
        g.DrawEllipse(outer, px - r, py - r, r * 2, r * 2);
        g.DrawEllipse(inner, px - r, py - r, r * 2, r * 2);
        g.DrawLine(outer, px - r * 1.4f, py, px + r * 1.4f, py);
        g.DrawLine(outer, px, py - r * 1.4f, px, py + r * 1.4f);
        g.DrawLine(inner, px - r * 1.4f, py, px + r * 1.4f, py);
        g.DrawLine(inner, px, py - r * 1.4f, px, py + r * 1.4f);
    }

    private JsonObject CmdScreenshot(JsonElement p)
    {
        bool hideSensitive = OptBool(p, "hide_sensitive", BridgeConfig.GetHideSensitiveEnabled());
        var fgHwnd = NativeWin32.GetForegroundWindow();
        if (hideSensitive && fgHwnd != IntPtr.Zero)
        {
            var fgProc = NativeWin32.GetProcessName(fgHwnd);
            var fgTitle = NativeWin32.GetWindowTitle(fgHwnd);
            if (UiTreeParser.IsSensitiveWindow(fgProc, fgTitle))
                return ErrorJson("blocked", $"Screenshots are paused while a password manager or credential prompt ({fgProc}) is in front.");
        }
        int quality = Math.Clamp(OptInt(p, "quality", 75), 10, 100);
        int maxWidth = Math.Clamp(OptInt(p, "max_width", 1080), 160, 2160);
        double scale = OptDouble(p, "scale", 0.0);
        var regionStr = OptString(p, "region").Trim();
        bool drawGrid = OptBool(p, "grid", false);
        int markerX = OptInt(p, "marker_x", -1);
        int markerY = OptInt(p, "marker_y", -1);
        bool hasMarker = markerX >= 0 && markerY >= 0;
        var (screenW, screenH) = NativeWin32.GetPrimaryScreenSize();

        int capX = 0, capY = 0, capW = screenW, capH = screenH;
        if (!string.IsNullOrEmpty(regionStr))
        {
            var parts = regionStr.Split(',').Select(s => int.TryParse(s.Trim(), out int v) ? v : -1).ToArray();
            if (parts.Length == 4 && parts.All(v => v >= 0))
            {
                // Android & agent-guide format is left,top,right,bottom (e.g. 850,1140,1150,1200)
                int rx = Math.Clamp(parts[0], 0, screenW - 1);
                int ry = Math.Clamp(parts[1], 0, screenH - 1);
                int rw = parts[2] > parts[0] ? (parts[2] - parts[0]) : parts[2];
                int rh = parts[3] > parts[1] ? (parts[3] - parts[1]) : parts[3];
                capX = rx;
                capY = ry;
                capW = Math.Clamp(rw, 1, screenW - rx);
                capH = Math.Clamp(rh, 1, screenH - ry);
            }
        }

        // Capture ONLY the requested region directly from screen (up to 10x faster than full screen + clone!)
        using var work = new Bitmap(capW, capH, PixelFormat.Format24bppRgb);
        try
        {
            using var g = Graphics.FromImage(work);
            g.CopyFromScreen(capX, capY, 0, 0, new Size(capW, capH), CopyPixelOperation.SourceCopy);
        }
        catch (System.ComponentModel.Win32Exception ex)
        {
            return ErrorJson(
                "blocked",
                $"Screen capture blocked ({ex.Message}).",
                "The Windows workstation may be locked, on a UAC secure desktop, or in a non-interactive session."
            );
        }

        int srcW = work.Width;
        int srcH = work.Height;
        int targetW = srcW, targetH = srcH;
        if (scale >= 0.1 && scale <= 0.99)
        {
            targetW = Math.Max(1, (int)(srcW * scale));
            targetH = Math.Max(1, (int)(srcH * scale));
        }
        else if (scale == 0.0 && srcW > maxWidth)
        {
            double ratio = (double)maxWidth / srcW;
            targetW = maxWidth;
            targetH = Math.Max(1, (int)(srcH * ratio));
        }

        Bitmap finalBmp = work;
        bool ownsFinal = false;
        if (targetW != srcW || targetH != srcH)
        {
            finalBmp = new Bitmap(targetW, targetH, PixelFormat.Format24bppRgb);
            using var sg = Graphics.FromImage(finalBmp);
            sg.InterpolationMode = System.Drawing.Drawing2D.InterpolationMode.Bilinear;
            sg.CompositingQuality = System.Drawing.Drawing2D.CompositingQuality.HighSpeed;
            sg.PixelOffsetMode = System.Drawing.Drawing2D.PixelOffsetMode.HighSpeed;
            sg.DrawImage(work, 0, 0, targetW, targetH);
            ownsFinal = true;
        }

        try
        {
            int gridStepPx = 0;
            if (drawGrid)
                gridStepPx = DrawCoordinateGrid(finalBmp, capX, capY, srcW, srcH);
            if (hasMarker)
                DrawTapMarker(finalBmp, markerX, markerY, capX, capY, srcW, srcH);

            using var ms = new MemoryStream(32 * 1024);
            using var encParams = new EncoderParameters(1);
            encParams.Param[0] = new EncoderParameter(System.Drawing.Imaging.Encoder.Quality, (long)quality);
            finalBmp.Save(ms, JpegCodec, encParams);

            int imgW = finalBmp.Width;
            int imgH = finalBmp.Height;
            if (!hasMarker)
                _lastScreenshotMeta = new ScreenshotMeta(screenW, screenH, srcW, srcH, imgW, imgH, capX, capY);

            var d = new JsonObject
            {
                ["mime_type"] = "image/jpeg",
                ["image_base64"] = Convert.ToBase64String(ms.ToArray()),
                ["screen_width"] = screenW,
                ["screen_height"] = screenH,
                ["image_width"] = imgW,
                ["image_height"] = imgH,
                ["scale_x"] = (double)srcW / imgW,
                ["scale_y"] = (double)srcH / imgH,
                ["grid"] = drawGrid
            };
            if (gridStepPx > 0) d["grid_step_px"] = gridStepPx;
            if (capX > 0 || capY > 0)
            {
                d["region_offset_x"] = capX;
                d["region_offset_y"] = capY;
            }
            return OkJson(d);
        }
        finally
        {
            if (ownsFinal) finalBmp.Dispose();
        }
    }

    // =========================================================================
    // Target Resolution, Click & Tap
    // =========================================================================
    private sealed record TargetResolution(IndexedNode? Node, JsonObject? Error, bool KeyRebound = false, bool FromLiveScreen = true, ScreenSnapshot? Snapshot = null);

    private TargetResolution ResolveTargetNode(JsonElement p, bool allowTextSelector = true)
    {
        var keyParam = OptString(p, "key").Trim();
        var textParam = allowTextSelector ? UiTreeParser.CleanText(OptString(p, "text")) : "";
        long curGen = Interlocked.Read(ref _treeGeneration);

        if (!string.IsNullOrEmpty(keyParam))
        {
            var liveSnap = CaptureSnapshot(bumpGeneration: false, reuseIfFreshMs: 400);
            var exact = liveSnap.Nodes.FirstOrDefault(n => n.Key == keyParam);
            if (exact != null) return new TargetResolution(exact, null, false, true, liveSnap);

            if (_lastNodesByKey.TryGetValue(keyParam, out var prev) &&
                string.Equals(prev.PackageName, liveSnap.ForegroundPackage, StringComparison.OrdinalIgnoreCase) &&
                (!string.IsNullOrEmpty(prev.Text) || !string.IsNullOrEmpty(prev.Desc)))
            {
                var rebuilt = liveSnap.Nodes.Where(n =>
                    string.Equals(n.PackageName, prev.PackageName, StringComparison.OrdinalIgnoreCase) &&
                    n.Role == prev.Role && n.Text == prev.Text && n.Desc == prev.Desc).ToList();
                if (rebuilt.Count == 1)
                    return new TargetResolution(rebuilt[0], null, true, true, liveSnap);
            }

            return new TargetResolution(null, ErrorJson(
                "stale_key",
                $"Element key '{keyParam}' is no longer present on the current screen (foreground={liveSnap.ForegroundPackage}, tree_generation={curGen}).",
                "Re-read GET /api/screen to obtain fresh keys.",
                new JsonObject
                {
                    ["current_tree_generation"] = curGen,
                    ["foreground_package"] = liveSnap.ForegroundPackage,
                    ["screen_hash"] = liveSnap.ScreenHash
                }
            ));
        }

        if (!string.IsNullOrEmpty(textParam))
        {
            bool exact = OptBool(p, "exact", false);
            var filter = OptString(p, "filter");
            var pkgFilter = OptString(p, "package").Trim().ToLowerInvariant();
            var liveSnap = CaptureSnapshot(filter: filter, bumpGeneration: false, reuseIfFreshMs: string.IsNullOrEmpty(filter) ? 400 : 0);
            var matched = liveSnap.Nodes.Where(n =>
            {
                bool pkgOk = string.IsNullOrEmpty(pkgFilter) || n.PackageName.Contains(pkgFilter, StringComparison.OrdinalIgnoreCase);
                bool textOk = exact
                    ? n.Text.Equals(textParam, StringComparison.OrdinalIgnoreCase) || n.Desc.Equals(textParam, StringComparison.OrdinalIgnoreCase)
                    : n.Text.Contains(textParam, StringComparison.OrdinalIgnoreCase) || n.Desc.Contains(textParam, StringComparison.OrdinalIgnoreCase);
                return pkgOk && textOk;
            }).OrderBy(n => n.PackageName.Equals(liveSnap.ForegroundPackage, StringComparison.OrdinalIgnoreCase) && n.WindowType == "application" ? 0 : 1)
              .ThenBy(n => n.Id)
              .ToList();

            if (matched.Count == 0)
                return new TargetResolution(null, ErrorJson("not_found", $"No element matching text '{textParam}'.", "Call GET /api/find?text=... or GET /api/screen."));

            bool hasIndex = p.ValueKind == JsonValueKind.Object && p.TryGetProperty("index", out var idxEl) && idxEl.ValueKind == JsonValueKind.Number;
            if (matched.Count > 1 && !hasIndex)
            {
                var arr = new JsonArray();
                foreach (var m in matched) arr.Add(m.ToJson());
                return new TargetResolution(null, ErrorJson(
                    "ambiguous",
                    $"Text '{textParam}' matched {matched.Count} elements; pass 'index' (0..{matched.Count - 1}) or a stable 'key'.",
                    "Inspect matches in data.matches.",
                    new JsonObject { ["matches"] = arr }
                ));
            }
            int idx = hasIndex ? OptInt(p, "index", 0) : 0;
            if (idx < 0 || idx >= matched.Count)
                return new TargetResolution(null, ErrorJson("invalid_params", $"index {idx} out of range (0..{matched.Count - 1})."));
            return new TargetResolution(matched[idx], null, false, true, liveSnap);
        }

        if (p.ValueKind != JsonValueKind.Object || !p.TryGetProperty("node_id", out var nidEl) || nidEl.ValueKind == JsonValueKind.Null)
        {
            var expected = allowTextSelector ? "'key', 'text', or 'node_id'" : "'key' or 'node_id'";
            return new TargetResolution(null, ErrorJson("invalid_params", $"Provide {expected} to target an element."));
        }
        int nodeId = OptInt(p, "node_id", -1);
        if (!_lastNodes.TryGetValue(nodeId, out var target))
        {
            return new TargetResolution(null, ErrorJson(
                "node_gone",
                $"Node {nodeId} not found in latest tree snapshot (tree_generation={curGen}).",
                "Call GET /api/screen or pass a stable 'key' or 'text'.",
                new JsonObject { ["current_tree_generation"] = curGen }
            ));
        }
        return new TargetResolution(target, null, false, false, _lastSnapshot);
    }

    private JsonObject CmdClick(JsonElement p)
    {
        var (checkedGen, genErr) = CheckTreeGeneration(p);
        if (genErr != null) return genErr;

        bool longClick = OptBool(p, "long_click", false);
        bool isFast = OptBool(p, "fast", false) || !OptBool(p, "verify", true);
        var resolved = ResolveTargetNode(p, allowTextSelector: true);
        if (resolved.Error != null || resolved.Node == null) return resolved.Error!;
        var target = resolved.Node;

        // Reuse the snapshot already captured during target resolution (eliminates redundant full tree walk!)
        var beforeSnap = isFast ? null : (resolved.Snapshot ?? CaptureSnapshot(bumpGeneration: false, foregroundOnly: true, maxNodes: 180, fgBudgetMs: 180, reuseIfFreshMs: 500));
        long beforeVer = Interlocked.Read(ref _screenVersion);

        // NVDA-style semantic action cascade: UIA3 Invoke/Toggle/SelectionItem/ExpandCollapse/
        // LegacyIAccessible.DoDefaultAction -> MSAA IAccessible.accDoDefaultAction -> mouse fallback
        if (!longClick)
        {
            var nvdaRes = NvdaAccessibilityEngine.TryInvokeElement(target);
            if (nvdaRes.Invoked)
            {
                var data = new JsonObject
                {
                    ["method"] = nvdaRes.Method,
                    ["node_id"] = target.Id,
                    ["key"] = target.Key,
                    ["window_id"] = target.WindowId
                };
                if (resolved.KeyRebound) data["key_rebound"] = true;
                if (isFast)
                {
                    data["injected"] = true;
                    data["delivered"] = true;
                    data["fast"] = true;
                    data["fallback_used"] = false;
                    data["screen_version"] = Interlocked.Read(ref _screenVersion);
                }
                else
                {
                    AttachDeliveryVerdict(data, beforeSnap!, beforeVer, usedGestureOnly: false, fallbackUsed: false);
                }
                AttachGenerationMeta(data, checkedGen);
                AttachOptionalThumbnail(p, data);
                return OkJson(data);
            }
            if (!nvdaRes.FoundLiveElement && !resolved.FromLiveScreen)
            {
                var liveFallback = UiTreeParser.FindMatchingElement(target);
                if (liveFallback == null)
                {
                    long curGen = Interlocked.Read(ref _treeGeneration);
                    return ErrorJson(
                        "node_gone",
                        $"Node {target.Id} ({target.Key}) is no longer present at its expected position on screen.",
                        "Re-read GET /api/screen or target by stable 'key' or 'text'.",
                        new JsonObject { ["current_tree_generation"] = curGen }
                    );
                }
            }
        }
        else if (!resolved.FromLiveScreen && !NvdaAccessibilityEngine.ElementExistsLive(target))
        {
            long curGen = Interlocked.Read(ref _treeGeneration);
            return ErrorJson(
                "node_gone",
                $"Node {target.Id} ({target.Key}) is no longer present at its expected position on screen.",
                "Re-read GET /api/screen or target by stable 'key' or 'text'.",
                new JsonObject { ["current_tree_generation"] = curGen }
            );
        }

        bool ok = NativeWin32.ClickAt(target.Cx, target.Cy, longClick);
        if (!ok) return ErrorJson("blocked", $"Failed to click node {target.Id} ({target.Key}).", extra: new JsonObject { ["injected"] = false, ["delivered"] = false });

        var fb = new JsonObject
        {
            ["method"] = "mouse_fallback",
            ["node_id"] = target.Id,
            ["key"] = target.Key,
            ["x"] = target.Cx,
            ["y"] = target.Cy
        };
        if (resolved.KeyRebound) fb["key_rebound"] = true;
        if (isFast)
        {
            fb["injected"] = true;
            fb["delivered"] = true;
            fb["fast"] = true;
            fb["fallback_used"] = true;
            fb["screen_version"] = Interlocked.Read(ref _screenVersion);
        }
        else
        {
            AttachDeliveryVerdict(fb, beforeSnap!, beforeVer, usedGestureOnly: true, fallbackUsed: true, tapX: target.Cx, tapY: target.Cy);
        }
        AttachGenerationMeta(fb, checkedGen);
        AttachOptionalThumbnail(p, fb);
        return OkJson(fb);
    }

    private JsonObject CmdTap(JsonElement p)
    {
        var (checkedGen, genErr) = CheckTreeGeneration(p);
        if (genErr != null) return genErr;

        double rawX = OptDouble(p, "x", -1.0);
        double rawY = OptDouble(p, "y", -1.0);
        string coordSpace = OptString(p, "coord_space", "raw");
        bool longClick = OptBool(p, "long_click", false);
        bool isFast = OptBool(p, "fast", false) || !OptBool(p, "verify", true);
        var (screenW, screenH) = NativeWin32.GetPrimaryScreenSize();
        var resolved = CoordinateMapper.ResolveTapCoordinates(rawX, rawY, coordSpace, screenW, screenH, _lastScreenshotMeta);
        if (!resolved.HasValue)
            return ErrorJson("invalid_params", $"Invalid coordinates ({rawX}, {rawY}).");

        int x = resolved.Value.X;
        int y = resolved.Value.Y;

        var beforeSnap = isFast ? null : CaptureSnapshot(bumpGeneration: false, foregroundOnly: true, maxNodes: 180, fgBudgetMs: 160, reuseIfFreshMs: 500);
        long beforeVer = Interlocked.Read(ref _screenVersion);
        bool ok = NativeWin32.ClickAt(x, y, longClick);
        if (!ok) return ErrorJson("blocked", "Mouse tap failed.", extra: new JsonObject { ["injected"] = false, ["delivered"] = false });

        var data = new JsonObject
        {
            ["x"] = x,
            ["y"] = y,
            ["coord_space"] = resolved.Value.UsedCoordSpace,
            ["screen_width"] = screenW,
            ["screen_height"] = screenH,
            ["long_click"] = longClick
        };
        if (isFast)
        {
            data["injected"] = true;
            data["delivered"] = true;
            data["fast"] = true;
            data["fallback_used"] = false;
            data["screen_version"] = Interlocked.Read(ref _screenVersion);
        }
        else
        {
            AttachDeliveryVerdict(data, beforeSnap!, beforeVer, usedGestureOnly: true, fallbackUsed: false, tapX: x, tapY: y);
        }
        AttachGenerationMeta(data, checkedGen);
        AttachOptionalThumbnail(p, data, markerX: x, markerY: y);
        return OkJson(data);
    }

    // =========================================================================
    // Text, Clipboard & Paste
    // =========================================================================
    private static bool SetClipboardText(string text) => NativeWin32.RunOnSta(() =>
    {
        try { System.Windows.Forms.Clipboard.SetText(text ?? ""); return true; }
        catch { return false; }
    });

    private static bool ClearClipboard() => NativeWin32.RunOnSta(() =>
    {
        try { System.Windows.Forms.Clipboard.Clear(); return true; }
        catch { return false; }
    });

    private static (string? Text, bool Ok) GetClipboardText() => NativeWin32.RunOnSta(() =>
    {
        try
        {
            if (System.Windows.Forms.Clipboard.ContainsText())
                return (System.Windows.Forms.Clipboard.GetText(), true);
            return ("", true);
        }
        catch
        {
            return ((string?)null, false);
        }
    });

    private JsonObject CmdClipboardSet(JsonElement p)
    {
        if (OptBool(p, "clear", false)) return CmdClipboardClear();
        var text = OptString(p, "text");
        return SetClipboardText(text)
            ? OkJson(new JsonObject { ["clipboard_set"] = true, ["length"] = text.Length })
            : ErrorJson("clipboard_error", "Failed to write Windows clipboard.");
    }

    private JsonObject CmdClipboardClear() => ClearClipboard()
        ? OkJson(new JsonObject { ["clipboard_cleared"] = true })
        : ErrorJson("clipboard_error", "Failed to clear Windows clipboard.");

    private JsonObject CmdClipboardGet()
    {
        var (text, ok) = GetClipboardText();
        if (!ok || text == null) return ErrorJson("clipboard_error", "Failed to read Windows clipboard.");
        return OkJson(new JsonObject { ["text"] = text, ["length"] = text.Length });
    }

    private JsonObject CmdPaste(JsonElement p)
    {
        var (checkedGen, genErr) = CheckTreeGeneration(p);
        if (genErr != null) return genErr;

        bool isFast = OptBool(p, "fast", false) || !OptBool(p, "verify", true);
        bool hasExplicit = !string.IsNullOrEmpty(OptString(p, "key")) ||
                           (p.ValueKind == JsonValueKind.Object && p.TryGetProperty("node_id", out var ne) && ne.ValueKind != JsonValueKind.Null);

        var beforeSnap = isFast ? null : CaptureSnapshot(bumpGeneration: false, foregroundOnly: true, maxNodes: 180, fgBudgetMs: 160, reuseIfFreshMs: 500);
        long beforeVer = Interlocked.Read(ref _screenVersion);

        if (hasExplicit)
        {
            var resolved = ResolveTargetNode(p, allowTextSelector: false);
            if (resolved.Error != null || resolved.Node == null) return resolved.Error!;
            bool focused = NvdaAccessibilityEngine.FocusElement(resolved.Node);
            if (!focused && !resolved.FromLiveScreen)
            {
                return ErrorJson("node_gone", $"Target node {resolved.Node.Id} ({resolved.Node.Key}) is no longer present for paste.",
                    "Re-read GET /api/screen and retry.", new JsonObject { ["current_tree_generation"] = Interlocked.Read(ref _treeGeneration) });
            }
            if (!focused) NativeWin32.ClickAt(resolved.Node.Cx, resolved.Node.Cy);
            Thread.Sleep(60);
        }

        bool ok = NativeWin32.SendKeyCombo(new ushort[] { 0x11, (ushort)'V' }); // Ctrl+V
        if (!ok) return ErrorJson("input_rejected", "Failed to inject Ctrl+V paste.");

        var data = new JsonObject { ["pasted"] = true, ["method"] = "ctrl_v" };
        if (isFast)
        {
            data["injected"] = true;
            data["delivered"] = true;
            data["fast"] = true;
            data["fallback_used"] = false;
            data["screen_version"] = Interlocked.Read(ref _screenVersion);
        }
        else
        {
            AttachDeliveryVerdict(data, beforeSnap!, beforeVer, usedGestureOnly: false);
        }
        AttachGenerationMeta(data, checkedGen);
        AttachOptionalThumbnail(p, data);
        return OkJson(data);
    }

    private JsonObject CmdType(JsonElement p)
    {
        var (checkedGen, genErr) = CheckTreeGeneration(p);
        if (genErr != null) return genErr;

        var text = OptString(p, "text");
        bool clearFirst = OptBool(p, "clear_first", true);
        bool submit = OptBool(p, "submit", false);
        bool clearClipboard = OptBool(p, "clear_clipboard", false);
        bool isFast = OptBool(p, "fast", false) || !OptBool(p, "verify", true);
        bool hasExplicit = !string.IsNullOrEmpty(OptString(p, "key")) ||
                           (p.ValueKind == JsonValueKind.Object && p.TryGetProperty("node_id", out var ne) && ne.ValueKind != JsonValueKind.Null);

        var beforeSnap = isFast ? null : CaptureSnapshot(bumpGeneration: false, foregroundOnly: true, maxNodes: 180, fgBudgetMs: 160, reuseIfFreshMs: 500);
        long beforeVer = Interlocked.Read(ref _screenVersion);

        IndexedNode? targetNode = null;
        bool fromLiveScreen = true;
        if (hasExplicit)
        {
            var resolved = ResolveTargetNode(p, allowTextSelector: false);
            if (resolved.Error != null || resolved.Node == null) return resolved.Error!;
            targetNode = resolved.Node;
            fromLiveScreen = resolved.FromLiveScreen;
        }

        // Strategy 1: NVDA-style UIA3 ValuePattern / LegacyIAccessible.SetValue / MSAA put_accValue
        var nvdaType = NvdaAccessibilityEngine.TrySetText(targetNode, text, clearFirst, isFast);
        if (nvdaType.Applied)
        {
            if (submit) NativeWin32.SendKeyCombo(new ushort[] { 0x0D });
            var d = new JsonObject
            {
                ["method"] = nvdaType.Method,
                ["typed"] = text,
                ["text_after"] = nvdaType.ActualAfter,
                ["is_empty"] = string.IsNullOrEmpty(nvdaType.ActualAfter),
                ["showing_hint"] = false,
                ["submit"] = submit
            };
            if (nvdaType.IsMasked && !string.IsNullOrEmpty(text))
            {
                d["verified"] = false;
                d["verification"] = "length_only";
                d["length_matched"] = nvdaType.ActualAfter.Length == text.Length;
            }
            else
            {
                d["verified"] = nvdaType.Verified;
                d["verification"] = nvdaType.Verified ? "exact" : "unverified";
            }
            FinishTypeResponse(d, p, beforeSnap, beforeVer, isFast, fallbackUsed: false, checkedGen);
            return OkJson(d);
        }

        if (targetNode != null && !nvdaType.FoundLiveElement)
        {
            if (!fromLiveScreen)
            {
                return ErrorJson("node_gone", $"Node {targetNode.Id} ({targetNode.Key}) is no longer present on screen.",
                    "Re-read GET /api/screen or target by stable 'key'.",
                    new JsonObject { ["current_tree_generation"] = Interlocked.Read(ref _treeGeneration) });
            }
            // Click to focus if live screen target didn't expose UIA3/MSAA focusable pattern
            NativeWin32.ClickAt(targetNode.Cx, targetNode.Cy);
            Thread.Sleep(100);
        }

        AutomationElement? targetEl = null;
        try { targetEl = AutomationElement.FocusedElement; } catch { }

        // Strategy 2: Clipboard + optional Ctrl+A + Ctrl+V
        if (clearFirst)
        {
            NativeWin32.SendKeyCombo(new ushort[] { 0x11, (ushort)'A' }); // Ctrl+A
            Thread.Sleep(35);
            if (string.IsNullOrEmpty(text))
                NativeWin32.SendKeyCombo(new ushort[] { 0x08 }); // Backspace
        }

        if (!string.IsNullOrEmpty(text) && SetClipboardText(text))
        {
            if (NativeWin32.SendKeyCombo(new ushort[] { 0x11, (ushort)'V' }))
            {
                Thread.Sleep(isFast ? 40 : 100);
                if (clearClipboard) ClearClipboard();
                string? actualAfter = null;
                bool isMasked = false;
                if (targetEl != null)
                {
                    try { actualAfter = UiTreeParser.ReadRealValue(targetEl, out isMasked); } catch { }
                }
                bool exactVerified = !isMasked && actualAfter != null && actualAfter.Contains(text, StringComparison.Ordinal);
                if (submit) NativeWin32.SendKeyCombo(new ushort[] { 0x0D });

                var d = new JsonObject
                {
                    ["method"] = "clipboard_paste",
                    ["typed"] = text,
                    ["text_after"] = actualAfter,
                    ["submit"] = submit
                };
                if (isMasked)
                {
                    d["verified"] = false;
                    d["verification"] = "length_only";
                    d["length_matched"] = actualAfter != null && actualAfter.Length >= text.Length;
                }
                else
                {
                    d["verified"] = exactVerified;
                    d["verification"] = exactVerified ? "exact" : "unverified";
                }
                FinishTypeResponse(d, p, beforeSnap, beforeVer, isFast, fallbackUsed: true, checkedGen);
                return OkJson(d);
            }
        }

        // Strategy 3: Win32 Unicode SendInput typing (works in terminals, Electron, games, everything)
        bool unicodeOk = NativeWin32.TypeUnicodeText(text);
        if (clearClipboard) ClearClipboard();
        if (unicodeOk)
        {
            if (submit) NativeWin32.SendKeyCombo(new ushort[] { 0x0D });
            Thread.Sleep(isFast ? 30 : 90);
            string? actualAfter = null;
            bool isMasked = false;
            if (targetEl != null)
            {
                try { actualAfter = UiTreeParser.ReadRealValue(targetEl, out isMasked); } catch { }
            }
            bool exactVerified = !isMasked && actualAfter != null &&
                (string.IsNullOrEmpty(text) ? string.IsNullOrEmpty(actualAfter) : actualAfter.Contains(text, StringComparison.Ordinal));
            var d = new JsonObject
            {
                ["method"] = "win32_unicode_sendinput",
                ["typed"] = text,
                ["chars_typed"] = text.Length,
                ["text_after"] = actualAfter,
                ["verified"] = !isMasked && exactVerified,
                ["verification"] = isMasked ? "length_only" : (exactVerified ? "exact" : "unverified"),
                ["submit"] = submit
            };
            FinishTypeResponse(d, p, beforeSnap, beforeVer, isFast, fallbackUsed: true, checkedGen);
            return OkJson(d);
        }

        return ErrorJson("input_rejected", "All Windows text input strategies failed.");
    }

    private void FinishTypeResponse(JsonObject d, JsonElement p, ScreenSnapshot? beforeSnap, long beforeVer, bool isFast, bool fallbackUsed, long? checkedGen)
    {
        if (isFast)
        {
            d["injected"] = true;
            d["delivered"] = true;
            d["fast"] = true;
            d["fallback_used"] = fallbackUsed;
            d["screen_version"] = Interlocked.Read(ref _screenVersion);
        }
        else
        {
            AttachDeliveryVerdict(d, beforeSnap!, beforeVer, usedGestureOnly: false, fallbackUsed: fallbackUsed);
        }
        AttachGenerationMeta(d, checkedGen);
        AttachOptionalThumbnail(p, d);
    }

    // =========================================================================
    // Keys, Navigation Actions, Gestures, Scrolling
    // =========================================================================
    private JsonObject CmdKey(JsonElement p)
    {
        var (checkedGen, genErr) = CheckTreeGeneration(p);
        if (genErr != null) return genErr;

        bool isFast = OptBool(p, "fast", false) || !OptBool(p, "verify", true);
        var rawKeys = new List<string>();
        if (p.ValueKind == JsonValueKind.Object && p.TryGetProperty("keys", out var ka) && ka.ValueKind == JsonValueKind.Array)
        {
            foreach (var item in ka.EnumerateArray())
                rawKeys.Add(item.GetString() ?? "");
        }
        else
        {
            rawKeys.Add(OptString(p, "key"));
        }

        var keys = TreeGuard.NormalizeKeys(rawKeys);
        if (keys.Count == 0) return ErrorJson("invalid_params", "Provide 'key' or 'keys'.");

        var vks = new List<ushort>();
        foreach (var k in keys)
        {
            if (k == "RECENTS")
            {
                vks.Clear();
                vks.Add(0x5B); vks.Add(0x09); // Win+Tab
                break;
            }
            var vk = NativeWin32.ResolveVirtualKey(k);
            if (!vk.HasValue) return ErrorJson("invalid_params", $"Unsupported key: {k}");
            vks.Add(vk.Value);
        }

        var beforeSnap = isFast ? null : CaptureSnapshot(bumpGeneration: false, foregroundOnly: true, maxNodes: 180, fgBudgetMs: 160, reuseIfFreshMs: 500);
        long beforeVer = Interlocked.Read(ref _screenVersion);
        bool ok = NativeWin32.SendKeyCombo(vks);
        if (!ok) return ErrorJson("input_rejected", $"Failed to send key(s): {string.Join("+", keys)}");

        var data = new JsonObject();
        if (keys.Count == 1) data["key"] = keys[0];
        else data["keys"] = new JsonArray(keys.Select(k => JsonValue.Create(k)).ToArray());

        if (isFast)
        {
            data["injected"] = true;
            data["delivered"] = true;
            data["fast"] = true;
            data["fallback_used"] = false;
            data["screen_version"] = Interlocked.Read(ref _screenVersion);
        }
        else
        {
            AttachDeliveryVerdict(data, beforeSnap!, beforeVer, usedGestureOnly: false);
        }
        AttachGenerationMeta(data, checkedGen);
        AttachOptionalThumbnail(p, data);
        return OkJson(data);
    }

    private JsonObject CmdAction(JsonElement p)
    {
        var (checkedGen, genErr) = CheckTreeGeneration(p);
        if (genErr != null) return genErr;

        var action = OptString(p, "action").ToLowerInvariant();
        var (w, h) = NativeWin32.GetPrimaryScreenSize();
        var beforeSnap = CaptureSnapshot(bumpGeneration: false, foregroundOnly: true, maxNodes: 180, fgBudgetMs: 160, reuseIfFreshMs: 500);
        long beforeVer = Interlocked.Read(ref _screenVersion);

        bool ok = action switch
        {
            "back" => NativeWin32.SendKeyCombo(new ushort[] { 0x12, 0x25 }),          // Alt+Left
            "home" => NativeWin32.SendKeyCombo(new ushort[] { 0x5B, (ushort)'D' }),  // Win+D
            "recents" => NativeWin32.SendKeyCombo(new ushort[] { 0x5B, 0x09 }),      // Win+Tab
            "notifications" => NativeWin32.SendKeyCombo(new ushort[] { 0x5B, (ushort)'N' }),
            "quick_settings" => NativeWin32.SendKeyCombo(new ushort[] { 0x5B, (ushort)'A' }),
            "scroll_down" => NativeWin32.ScrollWheel(-360, w / 2, h / 2),
            "scroll_up" => NativeWin32.ScrollWheel(360, w / 2, h / 2),
            _ => false
        };
        if (action is not ("back" or "home" or "recents" or "notifications" or "quick_settings" or "scroll_down" or "scroll_up"))
            return ErrorJson("invalid_params", $"Unsupported action: {action}");
        if (!ok) return ErrorJson("blocked", $"Action '{action}' failed.");

        var d = new JsonObject { ["action"] = action };
        AttachDeliveryVerdict(d, beforeSnap, beforeVer, usedGestureOnly: action is "scroll_down" or "scroll_up");
        AttachGenerationMeta(d, checkedGen);
        AttachOptionalThumbnail(p, d);
        return OkJson(d);
    }

    private JsonObject CmdReset()
    {
        var beforeSnap = CaptureSnapshot(bumpGeneration: false, foregroundOnly: true, maxNodes: 180, fgBudgetMs: 160, reuseIfFreshMs: 500);
        long beforeVer = Interlocked.Read(ref _screenVersion);
        NativeWin32.SendKeyCombo(new ushort[] { 0x1B }); // ESC
        Thread.Sleep(100);
        NativeWin32.SendKeyCombo(new ushort[] { 0x5B, (ushort)'D' }); // Win+D
        var d = new JsonObject { ["reset"] = true };
        AttachDeliveryVerdict(d, beforeSnap, beforeVer, usedGestureOnly: false, settleMs: 200);
        return OkJson(d);
    }

    private JsonObject CmdSwipe(JsonElement p)
    {
        var (checkedGen, genErr) = CheckTreeGeneration(p);
        if (genErr != null) return genErr;

        int sx = OptInt(p, "start_x", 0), sy = OptInt(p, "start_y", 0);
        int ex = OptInt(p, "end_x", 0), ey = OptInt(p, "end_y", 0);
        int dur = Math.Clamp(OptInt(p, "duration_ms", 300), 50, 3000);

        var beforeSnap = CaptureSnapshot(bumpGeneration: false, foregroundOnly: true, maxNodes: 180, fgBudgetMs: 160, reuseIfFreshMs: 500);
        long beforeVer = Interlocked.Read(ref _screenVersion);
        bool ok = NativeWin32.DragPath(sx, sy, ex, ey, dur);
        if (!ok) return ErrorJson("blocked", "Swipe drag failed.");

        var d = new JsonObject { ["swiped"] = true };
        AttachDeliveryVerdict(d, beforeSnap, beforeVer, usedGestureOnly: true, tapX: sx, tapY: sy);
        AttachGenerationMeta(d, checkedGen);
        AttachOptionalThumbnail(p, d);
        return OkJson(d);
    }

    private JsonObject CmdHoldAndDrag(JsonElement p)
    {
        var (checkedGen, genErr) = CheckTreeGeneration(p);
        if (genErr != null) return genErr;

        int sx = OptInt(p, "start_x", -1), sy = OptInt(p, "start_y", -1);
        int ex = OptInt(p, "end_x", -1), ey = OptInt(p, "end_y", -1);
        if (sx < 0 || sy < 0 || ex < 0 || ey < 0)
            return ErrorJson("invalid_params", "start_x, start_y, end_x, end_y are required.");

        int holdMs = Math.Clamp(OptInt(p, "hold_ms", 600), 50, 5000);
        int moveMs = Math.Clamp(OptInt(p, "move_ms", 350), 50, 5000);
        int endHoldMs = Math.Clamp(OptInt(p, "end_hold_ms", 0), 0, 5000);

        var beforeSnap = CaptureSnapshot(bumpGeneration: false, foregroundOnly: true, maxNodes: 180, fgBudgetMs: 160, reuseIfFreshMs: 500);
        long beforeVer = Interlocked.Read(ref _screenVersion);
        bool ok = NativeWin32.DragPath(sx, sy, ex, ey, moveMs, holdMs, endHoldMs);
        if (!ok) return ErrorJson("blocked", "Hold and drag failed.");

        var d = new JsonObject
        {
            ["hold_and_drag"] = true,
            ["start_x"] = sx, ["start_y"] = sy,
            ["end_x"] = ex, ["end_y"] = ey,
            ["hold_ms"] = holdMs, ["move_ms"] = moveMs
        };
        AttachDeliveryVerdict(d, beforeSnap, beforeVer, usedGestureOnly: true, tapX: sx, tapY: sy);
        AttachGenerationMeta(d, checkedGen);
        AttachOptionalThumbnail(p, d);
        return OkJson(d);
    }

    private JsonObject CmdGesture(JsonElement p)
    {
        var (checkedGen, genErr) = CheckTreeGeneration(p);
        if (genErr != null) return genErr;

        if (p.ValueKind != JsonValueKind.Object || !p.TryGetProperty("points", out var ptsEl) || ptsEl.ValueKind != JsonValueKind.Array || ptsEl.GetArrayLength() == 0)
            return ErrorJson("invalid_params", "Provide 'points' array for gesture.");

        var beforeSnap = CaptureSnapshot(bumpGeneration: false, foregroundOnly: true, maxNodes: 180, fgBudgetMs: 160, reuseIfFreshMs: 500);
        long beforeVer = Interlocked.Read(ref _screenVersion);
        var pts = ptsEl.EnumerateArray().ToList();

        int curX = OptInt(pts[0], "x", 0), curY = OptInt(pts[0], "y", 0);
        int firstHold = Math.Clamp(OptInt(pts[0], "hold_ms", 50), 0, 5000);
        NativeWin32.MouseDown(curX, curY);
        if (firstHold > 0) Thread.Sleep(firstHold);

        for (int i = 1; i < pts.Count; i++)
        {
            int nx = OptInt(pts[i], "x", curX), ny = OptInt(pts[i], "y", curY);
            int moveMs = Math.Clamp(OptInt(pts[i], "move_ms", 250), 50, 5000);
            int holdMs = Math.Clamp(OptInt(pts[i], "hold_ms", 0), 0, 5000);
            int steps = Math.Clamp(moveMs / 16, 4, 80);
            int delay = Math.Max(5, moveMs / steps);
            for (int s = 1; s <= steps; s++)
            {
                double t = (double)s / steps;
                NativeWin32.MoveMouse((int)Math.Round(curX + (nx - curX) * t), (int)Math.Round(curY + (ny - curY) * t));
                Thread.Sleep(delay);
            }
            curX = nx; curY = ny;
            if (holdMs > 0) Thread.Sleep(holdMs);
        }
        NativeWin32.MouseUp(curX, curY);

        var d = new JsonObject { ["gesture"] = "continuous_path", ["points"] = pts.Count };
        AttachDeliveryVerdict(d, beforeSnap, beforeVer, usedGestureOnly: true, tapX: curX, tapY: curY);
        AttachGenerationMeta(d, checkedGen);
        AttachOptionalThumbnail(p, d);
        return OkJson(d);
    }

    private JsonObject CmdScrollUntil(JsonElement p)
    {
        var targetText = UiTreeParser.CleanText(OptString(p, "text"));
        var targetKey = OptString(p, "key").Trim();
        var direction = OptString(p, "direction", "down").ToLowerInvariant();
        int maxScrolls = Math.Clamp(OptInt(p, "max_scrolls", 10), 1, 30);
        if (string.IsNullOrEmpty(targetText) && string.IsNullOrEmpty(targetKey))
            return ErrorJson("invalid_params", "Provide 'text' or 'key' to scroll_until.");

        var (w, h) = NativeWin32.GetPrimaryScreenSize();
        int performed = 0;
        bool reachedEnd = false;

        for (int step = 0; step <= maxScrolls; step++)
        {
            var snap = CaptureSnapshot(bumpGeneration: true);
            var match = snap.Nodes.FirstOrDefault(n =>
                (!string.IsNullOrEmpty(targetKey) && n.Key == targetKey) ||
                (!string.IsNullOrEmpty(targetText) && (n.Text.Contains(targetText, StringComparison.OrdinalIgnoreCase) || n.Desc.Contains(targetText, StringComparison.OrdinalIgnoreCase))));
            if (match != null)
            {
                return OkJson(new JsonObject
                {
                    ["found"] = true,
                    ["scrolls_performed"] = performed,
                    ["reached_end"] = false,
                    ["tree_generation"] = Interlocked.Read(ref _treeGeneration),
                    ["screen_hash"] = snap.ScreenHash,
                    ["match"] = match.ToJson()
                });
            }
            if (step == maxScrolls) break;

            var prevHash = snap.ScreenHash;
            NativeWin32.ScrollWheel(direction == "up" ? 480 : -480, w / 2, h / 2);
            performed++;
            Thread.Sleep(300);
            if (CaptureSnapshot(bumpGeneration: false).ScreenHash == prevHash)
            {
                reachedEnd = true;
                break;
            }
        }

        var finalSnap = CaptureSnapshot(bumpGeneration: true);
        return OkJson(new JsonObject
        {
            ["found"] = false,
            ["scrolls_performed"] = performed,
            ["reached_end"] = reachedEnd,
            ["tree_generation"] = Interlocked.Read(ref _treeGeneration),
            ["screen_hash"] = finalSnap.ScreenHash
        });
    }

    // =========================================================================
    // Apps, URLs, Files (Two-Way Auto-Deleting Relay), Notifications, Telemetry
    // =========================================================================
    private JsonObject CmdForceStop(JsonElement p)
    {
        var pkg = OptString(p, "package").Trim();
        if (string.IsNullOrEmpty(pkg)) return ErrorJson("invalid_params", "'package' is required.");
        if (pkg.EndsWith(".exe", StringComparison.OrdinalIgnoreCase)) pkg = pkg[..^4];
        int killed = 0;
        foreach (var proc in Process.GetProcessesByName(pkg))
        {
            try { proc.Kill(entireProcessTree: true); killed++; } catch { }
        }
        return OkJson(new JsonObject { ["package"] = pkg, ["killed_count"] = killed, ["background_killed"] = killed > 0 });
    }

    private JsonObject CmdLaunch(JsonElement p)
    {
        var query = OptString(p, "package_or_name").Trim();
        if (string.IsNullOrEmpty(query)) return ErrorJson("invalid_params", "'package_or_name' is required.");

        var beforeSnap = CaptureSnapshot(bumpGeneration: false, foregroundOnly: true, maxNodes: 180, fgBudgetMs: 160, reuseIfFreshMs: 500);
        long beforeVer = Interlocked.Read(ref _screenVersion);

        string targetToRun = query;
        if (!File.Exists(query))
        {
            // Search Start Menu shortcuts by friendly name
            var startDirs = new[]
            {
                Environment.GetFolderPath(Environment.SpecialFolder.CommonPrograms),
                Environment.GetFolderPath(Environment.SpecialFolder.Programs)
            };
            foreach (var dir in startDirs)
            {
                if (string.IsNullOrEmpty(dir) || !Directory.Exists(dir)) continue;
                try
                {
                    var match = Directory.EnumerateFiles(dir, "*.lnk", SearchOption.AllDirectories)
                        .FirstOrDefault(f => Path.GetFileNameWithoutExtension(f).Contains(query, StringComparison.OrdinalIgnoreCase));
                    if (match != null) { targetToRun = match; break; }
                }
                catch { }
            }
        }

        try
        {
            Process.Start(new ProcessStartInfo { FileName = targetToRun, UseShellExecute = true });
        }
        catch (Exception ex)
        {
            return ErrorJson("not_found", $"Could not launch '{query}': {ex.Message}", "Use GET /api/packages?q=... to see installed apps.");
        }

        var d = new JsonObject { ["launched"] = targetToRun };
        AttachDeliveryVerdict(d, beforeSnap, beforeVer, usedGestureOnly: false, settleMs: 400);
        return OkJson(d);
    }

    private static string GetDownloadsRoot() =>
        Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.UserProfile), "Downloads");

    private static string ResolveDownloadPath(string rawPath)
    {
        if (Path.IsPathRooted(rawPath) && File.Exists(rawPath)) return rawPath;
        var norm = rawPath.Replace('/', Path.DirectorySeparatorChar).TrimStart(Path.DirectorySeparatorChar);
        var dl = GetDownloadsRoot();
        foreach (var prefix in new[] { "Downloads" + Path.DirectorySeparatorChar, "Download" + Path.DirectorySeparatorChar })
        {
            if (norm.StartsWith(prefix, StringComparison.OrdinalIgnoreCase))
                norm = norm[prefix.Length..];
        }
        var candidate = Path.Combine(dl, norm);
        if (File.Exists(candidate)) return candidate;
        var inCustroll = Path.Combine(dl, "Custroll", Path.GetFileName(norm));
        if (File.Exists(inCustroll)) return inCustroll;
        return candidate;
    }

    private JsonObject CmdOpenFile(JsonElement p)
    {
        var rawPath = OptString(p, "path").Trim();
        if (string.IsNullOrEmpty(rawPath)) return ErrorJson("invalid_params", "'path' is required.");
        var fullPath = ResolveDownloadPath(rawPath);
        if (!File.Exists(fullPath)) return ErrorJson("not_found", $"File not found: '{rawPath}'.", "Call GET /api/files/list to inspect Downloads.");

        var beforeSnap = CaptureSnapshot(bumpGeneration: false, foregroundOnly: true, maxNodes: 180, fgBudgetMs: 160, reuseIfFreshMs: 500);
        long beforeVer = Interlocked.Read(ref _screenVersion);
        try
        {
            Process.Start(new ProcessStartInfo { FileName = fullPath, UseShellExecute = true });
        }
        catch (Exception ex)
        {
            return ErrorJson("no_handler", $"Failed to open '{fullPath}': {ex.Message}");
        }

        var d = new JsonObject { ["filename"] = Path.GetFileName(fullPath), ["path"] = fullPath };
        AttachDeliveryVerdict(d, beforeSnap, beforeVer, usedGestureOnly: false, settleMs: 400);
        bool handled = (d["app_changed"]?.GetValue<bool>() ?? false) || (d["screen_changed"]?.GetValue<bool>() ?? false);
        d["handled"] = handled;
        d["opened"] = handled;
        return OkJson(d);
    }

    private JsonObject CmdOpenUrl(JsonElement p)
    {
        var (checkedGen, genErr) = CheckTreeGeneration(p);
        if (genErr != null) return genErr;

        var rawUrl = OptString(p, "url").Trim();
        bool isFast = OptBool(p, "fast", false) || !OptBool(p, "verify", true);
        if (string.IsNullOrEmpty(rawUrl) || !Uri.TryCreate(rawUrl, UriKind.Absolute, out var uri))
            return ErrorJson("invalid_params", $"Invalid URL '{rawUrl}': must include a scheme (e.g. https://).");
        if (uri.Scheme.Equals("file", StringComparison.OrdinalIgnoreCase))
            return ErrorJson("invalid_params", "file:// URLs are not supported by /api/open_url.", "Use POST /api/open.");

        var beforeSnap = isFast ? null : CaptureSnapshot(bumpGeneration: false, foregroundOnly: true, maxNodes: 180, fgBudgetMs: 160, reuseIfFreshMs: 500);
        long beforeVer = Interlocked.Read(ref _screenVersion);
        try
        {
            Process.Start(new ProcessStartInfo { FileName = rawUrl, UseShellExecute = true });
        }
        catch (Exception ex)
        {
            return ErrorJson("no_handler", $"Failed to open URL '{rawUrl}': {ex.Message}");
        }

        var d = new JsonObject { ["url"] = rawUrl, ["scheme"] = uri.Scheme.ToLowerInvariant() };
        if (isFast)
        {
            d["injected"] = true; d["delivered"] = true; d["opened"] = true; d["handled"] = true;
            d["fast"] = true; d["fallback_used"] = false; d["screen_version"] = Interlocked.Read(ref _screenVersion);
        }
        else
        {
            AttachDeliveryVerdict(d, beforeSnap!, beforeVer, usedGestureOnly: false, settleMs: 400);
            bool handled = (d["app_changed"]?.GetValue<bool>() ?? false) || (d["screen_changed"]?.GetValue<bool>() ?? false);
            d["handled"] = handled; d["opened"] = handled;
        }
        AttachGenerationMeta(d, checkedGen);
        AttachOptionalThumbnail(p, d);
        return OkJson(d);
    }

    private JsonObject CmdReceiveFile(JsonElement p)
    {
        var fetchUrl = OptString(p, "fetch_url").Trim();
        var filename = Path.GetFileName(OptString(p, "filename", "file.bin").Trim());
        if (string.IsNullOrEmpty(filename)) filename = "file.bin";
        if (string.IsNullOrEmpty(fetchUrl)) return ErrorJson("invalid_params", "fetch_url is required.");

        using var fetchReq = new HttpRequestMessage(HttpMethod.Get, fetchUrl);
        var devSecret = BridgeConfig.GetDeviceSecret();
        if (!string.IsNullOrWhiteSpace(devSecret))
        {
            fetchReq.Headers.TryAddWithoutValidation("Authorization", $"Bearer {devSecret}");
            fetchReq.Headers.TryAddWithoutValidation("X-Custroll-Device-Secret", devSecret);
        }
        using var resp = Http.SendAsync(fetchReq).GetAwaiter().GetResult();
        if (!resp.IsSuccessStatusCode)
            return ErrorJson("download_failed", $"Failed to fetch cached file: HTTP {(int)resp.StatusCode}");

        var bytes = resp.Content.ReadAsByteArrayAsync().GetAwaiter().GetResult();
        var outDir = Path.Combine(GetDownloadsRoot(), "Custroll");
        Directory.CreateDirectory(outDir);
        var outPath = Path.Combine(outDir, filename);
        File.WriteAllBytes(outPath, bytes);

        BridgeConfig.Log($"Saved file: Downloads\\Custroll\\{filename} ({bytes.Length} bytes)");
        return OkJson(new JsonObject
        {
            ["saved"] = true,
            ["filename"] = filename,
            ["path"] = $"Download/Custroll/{filename}",
            ["full_path"] = outPath,
            ["size_bytes"] = bytes.Length
        });
    }

    private JsonObject CmdListFiles(JsonElement p)
    {
        var subdir = OptString(p, "subdir").Trim().Trim('/', '\\');
        var q = OptString(p, "q").Trim();
        int limit = Math.Clamp(OptInt(p, "limit", 50), 1, 200);
        var dl = GetDownloadsRoot();
        var searchRoot = string.IsNullOrEmpty(subdir) ? dl : Path.Combine(dl, subdir);
        var arr = new JsonArray();

        if (Directory.Exists(searchRoot))
        {
            var files = Directory.EnumerateFiles(searchRoot, "*", SearchOption.AllDirectories)
                .Select(f => new FileInfo(f))
                .OrderByDescending(f => f.LastWriteTimeUtc);

            foreach (var fi in files)
            {
                if (arr.Count >= limit) break;
                var rel = Path.GetRelativePath(dl, fi.FullName).Replace('\\', '/');
                if (!string.IsNullOrEmpty(q) && !fi.Name.Contains(q, StringComparison.OrdinalIgnoreCase) && !rel.Contains(q, StringComparison.OrdinalIgnoreCase))
                    continue;
                arr.Add(new JsonObject
                {
                    ["filename"] = fi.Name,
                    ["path"] = $"Download/{rel}",
                    ["relative_path"] = $"Download/{Path.GetDirectoryName(rel)?.Replace('\\', '/') ?? ""}".TrimEnd('/'),
                    ["mime_type"] = "application/octet-stream",
                    ["size_bytes"] = fi.Length,
                    ["date_modified"] = new DateTimeOffset(fi.LastWriteTimeUtc).ToUnixTimeSeconds()
                });
            }
        }
        return OkJson(new JsonObject { ["count"] = arr.Count, ["files"] = arr });
    }

    private JsonObject CmdPullFile(JsonElement p)
    {
        var rawPath = OptString(p, "path").Trim();
        var pushUrl = OptString(p, "push_url").Trim();
        long maxBytes = Math.Clamp(OptLong(p, "max_bytes", 25L * 1024 * 1024), 1024, 50L * 1024 * 1024);
        if (string.IsNullOrEmpty(rawPath) || string.IsNullOrEmpty(pushUrl))
            return ErrorJson("invalid_params", "'path' and 'push_url' are required.");

        var fullPath = ResolveDownloadPath(rawPath);
        if (!File.Exists(fullPath))
            return ErrorJson("not_found", $"File not found: '{rawPath}'.", "Call GET /api/files/list first.");

        var fi = new FileInfo(fullPath);
        if (fi.Length > maxBytes)
            return ErrorJson("invalid_params", $"File '{fi.Name}' ({fi.Length} bytes) exceeds max_bytes ({maxBytes}).");

        var bytes = File.ReadAllBytes(fullPath);
        using var req = new HttpRequestMessage(HttpMethod.Post, pushUrl) { Content = new ByteArrayContent(bytes) };
        var devSecret = BridgeConfig.GetDeviceSecret();
        if (!string.IsNullOrWhiteSpace(devSecret))
        {
            req.Headers.TryAddWithoutValidation("Authorization", $"Bearer {devSecret}");
            req.Headers.TryAddWithoutValidation("X-Custroll-Device-Secret", devSecret);
        }
        req.Headers.TryAddWithoutValidation("X-Filename", fi.Name);
        req.Headers.TryAddWithoutValidation("X-Mime-Type", "application/octet-stream");
        using var resp = Http.SendAsync(req).GetAwaiter().GetResult();
        if (!resp.IsSuccessStatusCode)
            return ErrorJson("download_failed", $"Relay upload failed: HTTP {(int)resp.StatusCode}");

        return OkJson(new JsonObject
        {
            ["pulled"] = true,
            ["filename"] = fi.Name,
            ["path"] = rawPath,
            ["mime_type"] = "application/octet-stream",
            ["size_bytes"] = bytes.Length
        });
    }

    private static JsonObject NoticeToJson(CapturedNotice n)
    {
        var o = new JsonObject
        {
            ["id"] = n.Id,
            ["kind"] = n.Kind,
            ["package"] = n.PackageName,
            ["text"] = n.Text,
            ["timestamp_ms"] = n.TimestampMs,
            ["source"] = n.Source
        };
        if (!string.IsNullOrEmpty(n.Title)) o["title"] = n.Title;
        if (!string.IsNullOrEmpty(n.SubText)) o["sub_text"] = n.SubText;
        return o;
    }

    private JsonObject CmdNotifications(JsonElement p)
    {
        bool hideSensitive = OptBool(p, "hide_sensitive", BridgeConfig.GetHideSensitiveEnabled());
        var items = NotificationStore.QueryNotifications(OptLong(p, "since_ms", 0), OptString(p, "package"), OptString(p, "q"), OptInt(p, "limit", 50), hideSensitive);
        var arr = new JsonArray();
        foreach (var i in items) arr.Add(NoticeToJson(i));
        return OkJson(new JsonObject { ["source"] = "uia_events", ["listener_enabled"] = _uiaSubscribed, ["count"] = arr.Count, ["notifications"] = arr });
    }

    private JsonObject CmdToasts(JsonElement p)
    {
        bool hideSensitive = OptBool(p, "hide_sensitive", BridgeConfig.GetHideSensitiveEnabled());
        var items = NotificationStore.QueryToasts(OptLong(p, "since_ms", 0), OptString(p, "package"), OptString(p, "q"), OptInt(p, "limit", 50), hideSensitive);
        var arr = new JsonArray();
        foreach (var i in items) arr.Add(NoticeToJson(i));
        return OkJson(new JsonObject { ["count"] = arr.Count, ["toasts"] = arr });
    }

    private JsonObject CmdDeviceInfo()
    {
        var (w, h) = NativeWin32.GetPrimaryScreenSize();
        NativeWin32.GetSystemPowerStatus(out var pwr);
        int battPct = pwr.BatteryLifePercent <= 100 ? pwr.BatteryLifePercent : -1;
        bool charging = pwr.ACLineStatus == 1;

        string netType = "none";
        bool wifi = false;
        try
        {
            foreach (var nic in NetworkInterface.GetAllNetworkInterfaces())
            {
                if (nic.OperationalStatus != OperationalStatus.Up) continue;
                if (nic.NetworkInterfaceType == NetworkInterfaceType.Wireless80211) { netType = "wifi"; wifi = true; break; }
                if (nic.NetworkInterfaceType == NetworkInterfaceType.Ethernet) { netType = "ethernet"; }
            }
        }
        catch { }

        int vol = NativeWin32.GetMasterVolumePercent();
        return OkJson(new JsonObject
        {
            ["platform"] = "windows",
            ["device_model"] = Environment.MachineName,
            ["android_version"] = $"Windows {Environment.OSVersion.Version}",
            ["sdk_int"] = Environment.OSVersion.Version.Build,
            ["app_version_name"] = BridgeConfig.AppVersion,
            ["app_version_code"] = BridgeConfig.AppVersionCode,
            ["battery_percent"] = battPct,
            ["charging"] = charging,
            ["charge_type"] = charging ? "ac" : "none",
            ["network_connected"] = netType != "none",
            ["network_type"] = netType,
            ["wifi_connected"] = wifi,
            ["screen_on"] = !NativeWin32.IsWorkstationLocked(),
            ["keyguard_locked"] = NativeWin32.IsWorkstationLocked(),
            ["screen_width"] = w,
            ["screen_height"] = h,
            ["density_dpi"] = NativeWin32.GetSystemDpi(),
            ["rotation"] = 0,
            ["volume_media"] = vol,
            ["volume_media_max"] = 100,
            ["ringer_mode"] = "normal",
            ["notification_listener_enabled"] = _uiaSubscribed
        });
    }

    // =========================================================================
    // Agent Incoming Calls (Rings Windows PC & Plays Agent Audio / SAPI TTS)
    // =========================================================================
    private JsonObject CmdIncomingCall(JsonElement p)
    {
        var callId = OptString(p, "call_id").Trim();
        if (string.IsNullOrEmpty(callId)) callId = Guid.NewGuid().ToString("N")[..12];
        var callerName = OptString(p, "caller_name", "Custroll AI Agent").Trim();
        if (string.IsNullOrEmpty(callerName)) callerName = "Custroll AI Agent";
        var message = OptString(p, "message").Trim();
        var audioUrl = OptString(p, "audio_fetch_url").Trim();
        if (string.IsNullOrEmpty(audioUrl)) audioUrl = OptString(p, "audio_url").Trim();
        var language = OptString(p, "language").Trim();
        float speechRate = (float)Math.Clamp(OptDouble(p, "speech_rate", 1.0), 0.5, 2.0);
        int ringTimeoutS = Math.Clamp(OptInt(p, "ring_timeout_s", 35), 5, 120);
        bool waitForAnswer = OptBool(p, "wait_for_answer", true);
        bool autoHangUp = OptBool(p, "auto_hang_up", true);

        var err = CallValidator.Validate(message, audioUrl);
        if (err != null) return ErrorJson("invalid_params", err);

        string localAudioPath = "";
        if (!string.IsNullOrEmpty(audioUrl))
        {
            try
            {
                using var audioReq = new HttpRequestMessage(HttpMethod.Get, audioUrl);
                var devSecret = BridgeConfig.GetDeviceSecret();
                var httpBase = BridgeConfig.GetHttpBaseUrl();
                if (!string.IsNullOrWhiteSpace(devSecret) && !string.IsNullOrWhiteSpace(httpBase) &&
                    audioUrl.StartsWith(httpBase, StringComparison.OrdinalIgnoreCase))
                {
                    audioReq.Headers.TryAddWithoutValidation("Authorization", $"Bearer {devSecret}");
                    audioReq.Headers.TryAddWithoutValidation("X-Custroll-Device-Secret", devSecret);
                }
                using var resp = Http.SendAsync(audioReq).GetAwaiter().GetResult();
                if (!resp.IsSuccessStatusCode)
                {
                    if (string.IsNullOrEmpty(message))
                        return ErrorJson("download_failed", $"Failed to download call audio: HTTP {(int)resp.StatusCode}");
                }
                else
                {
                    var bytes = resp.Content.ReadAsByteArrayAsync().GetAwaiter().GetResult();
                    if (bytes.Length > 0)
                    {
                        var dir = Path.Combine(Path.GetTempPath(), "custroll_call_audio");
                        Directory.CreateDirectory(dir);
                        var ext = audioUrl.Contains(".wav", StringComparison.OrdinalIgnoreCase) ? ".wav" : ".mp3";
                        localAudioPath = Path.Combine(dir, $"call_{callId}{ext}");
                        File.WriteAllBytes(localAudioPath, bytes);
                    }
                    else if (string.IsNullOrEmpty(message))
                    {
                        return ErrorJson("download_failed", "Downloaded call audio was empty.");
                    }
                }
            }
            catch (Exception ex)
            {
                if (string.IsNullOrEmpty(message))
                    return ErrorJson("download_failed", $"Error downloading call audio: {ex.Message}");
            }
        }

        var spec = new CallSpec(
            CallId: callId,
            CallerName: callerName,
            Message: message,
            AudioPath: localAudioPath,
            Language: language,
            SpeechRate: speechRate,
            RingTimeoutMs: ringTimeoutS * 1000L,
            AutoHangUpAfterAudio: autoHangUp
        );

        var (session, doneSignal) = CallManager.StartIncomingCall(spec);
        if (session == null || doneSignal == null)
        {
            if (!string.IsNullOrEmpty(localAudioPath)) { try { File.Delete(localAudioPath); } catch { } }
            return ErrorJson("busy", "Another agent call is already ringing or active on this device.", "Cancel via DELETE /api/calls/{call_id}.");
        }

        BridgeConfig.Log($"Ringing user: {callerName} ({spec.PlaybackMode})");
        if (!waitForAnswer)
        {
            return OkJson(new JsonObject
            {
                ["call_id"] = callId,
                ["caller_name"] = callerName,
                ["status"] = "ringing",
                ["playback_mode"] = spec.PlaybackMode,
                ["ring_timeout_s"] = ringTimeoutS
            });
        }

        doneSignal.Wait(TimeSpan.FromSeconds(ringTimeoutS + 120));
        var outcome = session.SnapshotOutcome();
        var d = new JsonObject
        {
            ["call_id"] = outcome.CallId,
            ["caller_name"] = outcome.CallerName,
            ["status"] = outcome.StatusName,
            ["answered"] = outcome.Answered,
            ["playback_mode"] = outcome.PlaybackMode,
            ["ring_duration_ms"] = outcome.RingDurationMs,
            ["total_duration_ms"] = outcome.TotalDurationMs
        };
        if (!string.IsNullOrEmpty(outcome.ErrorMessage)) d["error_message"] = outcome.ErrorMessage;
        return OkJson(d);
    }

    private JsonObject CmdCancelCall(JsonElement p)
    {
        var callId = OptString(p, "call_id").Trim();
        bool cancelled = CallManager.CancelCall(string.IsNullOrEmpty(callId) ? null : callId);
        return OkJson(new JsonObject { ["call_id"] = callId, ["cancelled"] = cancelled });
    }

    // =========================================================================
    // Batch Sequencing
    // =========================================================================
    private JsonObject CmdBatch(JsonElement p)
    {
        var (checkedGen, genErr) = CheckTreeGeneration(p);
        if (genErr != null) return genErr;

        if (p.ValueKind != JsonValueKind.Object || !p.TryGetProperty("ops", out var opsEl) || opsEl.ValueKind != JsonValueKind.Array)
            return ErrorJson("invalid_params", "'ops' array is required.");

        bool stopOnFailure = OptBool(p, "stop_on_failure", true);
        var results = new JsonArray();
        int completed = 0;
        bool allOk = true;
        var ops = opsEl.EnumerateArray().ToList();

        for (int i = 0; i < ops.Count; i++)
        {
            var op = ops[i];
            int delayMs = Math.Clamp(OptInt(op, "delay_ms", 0), 0, 10000);
            JsonObject res = ExecuteBatchOp(op, i);

            var item = new JsonObject { ["index"] = i, ["ok"] = res["ok"]?.GetValue<bool>() ?? false };
            if (res["data"] != null) item["data"] = res["data"]!.DeepClone();
            if (res["error"] != null) item["error"] = res["error"]!.DeepClone();
            results.Add(item);
            completed++;

            if (!(res["ok"]?.GetValue<bool>() ?? false))
            {
                allOk = false;
                if (stopOnFailure) break;
            }
            if (delayMs > 0 && i < ops.Count - 1) Thread.Sleep(delayMs);
        }

        var finalSnap = CaptureSnapshot(bumpGeneration: false);
        var outData = new JsonObject
        {
            ["all_ok"] = allOk,
            ["completed"] = completed,
            ["total"] = ops.Count,
            ["screen_hash"] = finalSnap.ScreenHash,
            ["app_hash"] = finalSnap.AppHash,
            ["screen_version"] = Interlocked.Read(ref _screenVersion),
            ["ime_up"] = false,
            ["foreground_package"] = finalSnap.ForegroundPackage,
            ["results"] = results
        };
        AttachGenerationMeta(outData, checkedGen);
        return OkJson(outData);
    }

    private JsonObject ExecuteBatchOp(JsonElement op, int index)
    {
        JsonElement BuildMerged(JsonObject obj)
        {
            foreach (var k in new[] { "tree_generation", "fast", "verify", "thumbnail", "thumbnail_scale", "thumbnail_quality" })
            {
                if (!obj.ContainsKey(k) && op.TryGetProperty(k, out var v))
                    obj[k] = JsonNode.Parse(v.GetRawText());
            }
            return JsonDocument.Parse(obj.ToJsonString()).RootElement;
        }

        if (op.TryGetProperty("tap", out var tapArr) && tapArr.ValueKind == JsonValueKind.Array && tapArr.GetArrayLength() >= 2)
            return CmdTap(BuildMerged(new JsonObject { ["x"] = tapArr[0].GetInt32(), ["y"] = tapArr[1].GetInt32(), ["long_click"] = OptBool(op, "long_click", false) }));

        if (op.TryGetProperty("click", out var clk))
        {
            var obj = clk.ValueKind == JsonValueKind.Object ? JsonNode.Parse(clk.GetRawText())!.AsObject()
                : clk.ValueKind == JsonValueKind.String ? new JsonObject { ["text"] = clk.GetString() }
                : new JsonObject { ["node_id"] = clk.GetInt32() };
            return CmdClick(BuildMerged(obj));
        }
        if (op.TryGetProperty("wait", out var w)) return CmdWait(w);
        if (op.TryGetProperty("text", out var txt))
        {
            var obj = new JsonObject { ["text"] = txt.GetString(), ["clear_first"] = OptBool(op, "clear_first", false), ["submit"] = OptBool(op, "submit", false) };
            if (op.TryGetProperty("node_id", out var ni)) obj["node_id"] = ni.GetInt32();
            if (op.TryGetProperty("key", out var ky)) obj["key"] = ky.GetString();
            if (op.TryGetProperty("clear_clipboard", out var cc)) obj["clear_clipboard"] = cc.GetBoolean();
            return CmdType(BuildMerged(obj));
        }
        if (op.TryGetProperty("clipboard", out var cb)) return CmdClipboardSet(BuildMerged(new JsonObject { ["text"] = cb.GetString() }));
        if (op.TryGetProperty("paste", out var pst))
            return CmdPaste(BuildMerged(pst.ValueKind == JsonValueKind.Object ? JsonNode.Parse(pst.GetRawText())!.AsObject() : new JsonObject()));
        if (op.TryGetProperty("key", out var k1)) return CmdKey(BuildMerged(new JsonObject { ["key"] = k1.GetString() }));
        if (op.TryGetProperty("keys", out var ks)) return CmdKey(BuildMerged(new JsonObject { ["keys"] = JsonNode.Parse(ks.GetRawText()) }));
        if (op.TryGetProperty("action", out var act)) return CmdAction(BuildMerged(new JsonObject { ["action"] = act.GetString() }));
        if (op.TryGetProperty("launch", out var lch)) return CmdLaunch(BuildMerged(new JsonObject { ["package_or_name"] = lch.GetString() }));
        if (op.TryGetProperty("open", out var opn)) return CmdOpenFile(BuildMerged(new JsonObject { ["path"] = opn.GetString() }));
        if (op.TryGetProperty("open_url", out var ou))
            return CmdOpenUrl(BuildMerged(ou.ValueKind == JsonValueKind.Object ? JsonNode.Parse(ou.GetRawText())!.AsObject() : new JsonObject { ["url"] = ou.GetString() }));
        if (op.TryGetProperty("scroll_until", out var su)) return CmdScrollUntil(su);
        if (op.TryGetProperty("swipe", out var sw) && sw.ValueKind == JsonValueKind.Array && sw.GetArrayLength() >= 4)
        {
            var o = new JsonObject { ["start_x"] = sw[0].GetInt32(), ["start_y"] = sw[1].GetInt32(), ["end_x"] = sw[2].GetInt32(), ["end_y"] = sw[3].GetInt32() };
            if (sw.GetArrayLength() >= 5) o["duration_ms"] = sw[4].GetInt32();
            return CmdSwipe(BuildMerged(o));
        }
        if (op.TryGetProperty("hold_and_drag", out var hd)) return CmdHoldAndDrag(BuildMerged(JsonNode.Parse(hd.GetRawText())!.AsObject()));
        if (op.TryGetProperty("gesture", out var ge)) return CmdGesture(BuildMerged(JsonNode.Parse(ge.GetRawText())!.AsObject()));
        return ErrorJson("invalid_params", $"Unknown batch op at index {index}");
    }

    // =========================================================================
    // JsonElement Helpers
    // =========================================================================
    private static string OptString(JsonElement el, string key, string def = "")
    {
        if (el.ValueKind == JsonValueKind.Object && el.TryGetProperty(key, out var v))
        {
            if (v.ValueKind == JsonValueKind.String) return v.GetString() ?? def;
            if (v.ValueKind != JsonValueKind.Null) return v.ToString();
        }
        return def;
    }

    private static bool OptBool(JsonElement el, string key, bool def)
    {
        if (el.ValueKind == JsonValueKind.Object && el.TryGetProperty(key, out var v))
        {
            if (v.ValueKind == JsonValueKind.True) return true;
            if (v.ValueKind == JsonValueKind.False) return false;
        }
        return def;
    }

    private static int OptInt(JsonElement el, string key, int def)
    {
        if (el.ValueKind == JsonValueKind.Object && el.TryGetProperty(key, out var v) && v.ValueKind == JsonValueKind.Number)
        {
            if (v.TryGetInt32(out var i)) return i;
            if (v.TryGetDouble(out var d)) return (int)Math.Round(d);
        }
        return def;
    }

    private static long OptLong(JsonElement el, string key, long def)
    {
        if (el.ValueKind == JsonValueKind.Object && el.TryGetProperty(key, out var v) && v.ValueKind == JsonValueKind.Number)
        {
            if (v.TryGetInt64(out var l)) return l;
            if (v.TryGetDouble(out var d)) return (long)Math.Round(d);
        }
        return def;
    }

    private static double OptDouble(JsonElement el, string key, double def)
    {
        if (el.ValueKind == JsonValueKind.Object && el.TryGetProperty(key, out var v) && v.ValueKind == JsonValueKind.Number && v.TryGetDouble(out var d))
            return d;
        return def;
    }
}

internal static class ListExtensions
{
    public static T? FirstOrNull<T>(this List<T> list) where T : class => list.Count > 0 ? list[0] : null;
}
