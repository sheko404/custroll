using System.Security.Cryptography;
using System.Text;
using System.Text.Json.Nodes;
using System.Text.RegularExpressions;
using System.Windows.Automation;

namespace Custroll.Windows;

public sealed record WindowSummary(
    int WindowId,
    string Type,
    string PackageName,
    string Title,
    int Layer,
    bool Active,
    bool Focused,
    int Left,
    int Top,
    int Right,
    int Bottom
)
{
    public JsonObject ToJson()
    {
        var o = new JsonObject
        {
            ["window_id"] = WindowId,
            ["type"] = Type,
            ["package"] = PackageName,
            ["layer"] = Layer,
            ["active"] = Active,
            ["focused"] = Focused,
            ["bounds"] = new JsonArray(Left, Top, Right, Bottom)
        };
        if (!string.IsNullOrEmpty(Title)) o["title"] = Title;
        return o;
    }
}

public sealed record IndexedNode(
    int Id,
    string Key,
    int WindowId,
    string WindowType,
    string PackageName,
    int Layer,
    string Role,
    string Text,
    int TextLength,
    string Desc,
    string Hint,
    string ViewId,
    int Left,
    int Top,
    int Right,
    int Bottom,
    int Cx,
    int Cy,
    bool Clickable,
    bool Editable,
    bool Scrollable,
    bool MoreBelow,
    bool MoreAbove,
    int ItemCount,
    bool Checked,
    bool Focused,
    bool IsPassword,
    string Source = "uia3",
    string AriaRole = "",
    string DefaultAction = ""
)
{
    public JsonObject ToJson(bool? hideSensitive = null)
    {
        bool redactPwd = IsPassword && (hideSensitive ?? BridgeConfig.GetHideSensitiveEnabled());
        var o = new JsonObject
        {
            ["id"] = Id,
            ["key"] = Key,
            ["window_id"] = WindowId,
            ["window_type"] = WindowType,
            ["package"] = PackageName,
            ["layer"] = Layer,
            ["role"] = Role,
            ["text"] = redactPwd ? UiTreeParser.PasswordPlaceholder : Text,
            ["text_length"] = redactPwd ? 0 : TextLength,
            ["desc"] = Desc,
            ["bounds"] = new JsonArray(Left, Top, Right, Bottom),
            ["cx"] = Cx,
            ["cy"] = Cy,
            ["clickable"] = Clickable,
            ["editable"] = Editable,
            ["scrollable"] = Scrollable,
            ["checked"] = Checked,
            ["focused"] = Focused
        };
        if (IsPassword) o["is_password"] = true;
        if (!string.IsNullOrEmpty(Hint)) o["hint"] = Hint;
        if (!string.IsNullOrEmpty(ViewId)) o["view_id"] = ViewId;
        if (!string.IsNullOrEmpty(Source)) o["a11y_source"] = Source;
        if (!string.IsNullOrEmpty(AriaRole)) o["aria_role"] = AriaRole;
        if (!string.IsNullOrEmpty(DefaultAction)) o["default_action"] = DefaultAction;
        if (Scrollable)
        {
            o["more_below"] = MoreBelow;
            o["more_above"] = MoreAbove;
            if (ItemCount >= 0) o["item_count"] = ItemCount;
        }
        return o;
    }
}

public sealed record ScreenSnapshot(
    string ForegroundPackage,
    List<WindowSummary> Windows,
    List<IndexedNode> Nodes,
    IndexedNode? FocusedNode,
    bool ImeUp,
    string ScreenHash,
    string AppHash,
    Dictionary<string, string> WindowHashes,
    string AccessibilityEngine = "nvda_hybrid_uia3_msaa",
    string AccessibilityCoverage = "full",
    string FallbackRecommended = "",
    bool SensitivePaused = false,
    string SensitiveReason = ""
);

/// <summary>
/// Windows UI Automation tree parser mirroring Android's AccessibilityTreeParser:
/// multi-window merged tree, stable keys, bidi stripping, scroll extent, hashes, and live element resolution.
/// </summary>
public static class UiTreeParser
{
    public const string PasswordPlaceholder = "[PASSWORD_REDACTED]";

    private static readonly string[] SensitiveProcessSubstrings =
    {
        "1password", "bitwarden", "keepass", "dashlane", "lastpass",
        "enpass", "nordpass", "protonpass", "keeperpasswordmanager", "roboform",
        "credentialuibroker", "consent", "lockapp", "logonui", "winlogon", "authhost"
    };

    private static readonly string[] SensitiveTitleKeywords =
    {
        "windows security", "user account control", "enter network credentials",
        "windows hello", "confirm your identity", "unlock vault", "master password"
    };

    public static bool IsSensitiveWindow(string? processName, string? title = "")
    {
        var p = (processName ?? "").Trim().ToLowerInvariant();
        var t = (title ?? "").Trim().ToLowerInvariant();
        if (p.Length > 0 && SensitiveProcessSubstrings.Any(s => p.Contains(s, StringComparison.Ordinal)))
            return true;
        if (t.Length > 0 && SensitiveTitleKeywords.Any(k => t.Contains(k, StringComparison.Ordinal)))
            return true;
        return false;
    }
    private static readonly Regex BidiRegex = new(@"[\u200B-\u200F\u202A-\u202E\u2066-\u2069\uFEFF]+", RegexOptions.Compiled);

    private static readonly HashSet<string> ChromeClasses = new(StringComparer.OrdinalIgnoreCase)
    {
        "Shell_TrayWnd", "Shell_SecondaryTrayWnd", "Progman", "WorkerW"
    };

    private static readonly HashSet<string> ClickableRoles = new(StringComparer.OrdinalIgnoreCase)
    {
        "Button", "Hyperlink", "MenuItem", "TabItem", "ListItem", "CheckBox",
        "RadioButton", "SplitButton", "ComboBox", "TreeItem", "DataItem"
    };

    public static string CleanText(string? raw)
    {
        if (string.IsNullOrEmpty(raw)) return "";
        return BidiRegex.Replace(raw, "").Trim();
    }

    public static string GetForegroundPackage()
    {
        var fg = NativeWin32.GetForegroundWindow();
        return fg != IntPtr.Zero ? NativeWin32.GetProcessNameForWindow(fg) : "unknown";
    }

    public static ScreenSnapshot ParseAllWindows(
        int screenW,
        int screenH,
        bool full = false,
        string filter = "",
        HashSet<string>? excludePackages = null,
        bool foregroundOnly = false,
        int maxNodes = 320,
        int fgBudgetMs = 350,
        bool? hideSensitive = null)
    {
        bool hide = hideSensitive ?? BridgeConfig.GetHideSensitiveEnabled();
        excludePackages ??= new HashSet<string>(StringComparer.OrdinalIgnoreCase);
        var filterMode = (filter ?? "").Trim().ToLowerInvariant();
        int maxTextLen = full ? 32000 : 4000;

        var fgHwnd = NativeWin32.GetForegroundWindow();
        var fgPkgDetected = fgHwnd != IntPtr.Zero ? NativeWin32.GetProcessNameForWindow(fgHwnd) : "unknown";

        var topWindows = EnumerateTopWindows(fgHwnd, screenW, screenH);
        var fgRect = topWindows.FirstOrDefault(t => t.Hwnd == fgHwnd)?.Rect;
        var summaries = new List<WindowSummary>();
        var outNodes = new List<IndexedNode>();
        var hashParts = new StringBuilder(2048);
        var appHashParts = new StringBuilder(2048);
        var perPkgHash = new Dictionary<string, StringBuilder>(StringComparer.OrdinalIgnoreCase);
        var seenBounds = new HashSet<string>();
        var keyOcc = new Dictionary<string, int>();
        int counter = 0;

        if (topWindows.Count == 0)
        {
            // All windows minimized or empty desktop: provide Desktop summary and walk RootElement safely
            var desktopSummary = new WindowSummary(
                WindowId: 0,
                Type: "application",
                PackageName: "explorer",
                Title: "Desktop",
                Layer: 1,
                Active: true,
                Focused: true,
                Left: 0, Top: 0, Right: screenW, Bottom: screenH
            );
            summaries.Add(desktopSummary);
            var pkgSb = new StringBuilder(512);
            perPkgHash["explorer"] = pkgSb;
            try
            {
                int added = NvdaAccessibilityEngine.WalkWindowHybrid(
                    IntPtr.Zero, 0, "application", "explorer", 1, screenW, screenH,
                    maxTextLen, filterMode, skipOutput: false, isFgAppWindow: true,
                    seenBounds, keyOcc, hashParts, appHashParts, pkgSb,
                    outNodes, ref counter, hideSensitive: hide);

                if (added == 0)
                {
                    var root = AutomationElement.RootElement;
                    if (root != null)
                    {
                        WalkElement(
                            root, 0, "application", "explorer", 1, screenW, screenH,
                            maxTextLen, filterMode, skipOutput: false, isFgAppWindow: true,
                            seenBounds, keyOcc, hashParts, appHashParts, pkgSb,
                            outNodes, ref counter, "0", 0, hide
                        );
                    }
                }
            }
            catch { }
        }

        // Pause tree reads while a password manager or system credential prompt is in front (when hideSensitive is on)
        var fgWinInfo = topWindows.FirstOrDefault(w => w.Hwnd == fgHwnd);
        string fgTitleDetected = fgWinInfo?.Title ?? "";
        if (hide && IsSensitiveWindow(fgPkgDetected, fgTitleDetected))
        {
            string reason = $"Tree reads paused while password manager or credential prompt ({fgPkgDetected}) is in front.";
            return new ScreenSnapshot(
                ForegroundPackage: fgPkgDetected,
                Windows: new List<WindowSummary>(),
                Nodes: new List<IndexedNode>(),
                FocusedNode: null,
                ImeUp: false,
                ScreenHash: Sha16("SENSITIVE_PAUSED|" + fgPkgDetected),
                AppHash: Sha16("SENSITIVE_PAUSED|" + fgPkgDetected),
                WindowHashes: new Dictionary<string, string>(),
                AccessibilityEngine: "nvda_hybrid_uia3_msaa",
                AccessibilityCoverage: "paused_sensitive",
                FallbackRecommended: "",
                SensitivePaused: true,
                SensitiveReason: reason
            );
        }

        // Walk foreground window first + up to 5 visible top windows (for speed and multi-window dialog visibility)
        int walkedWindows = 0;
        foreach (var w in topWindows)
        {
            bool isChrome = ChromeClasses.Contains(w.ClassName);
            string wType = isChrome ? "system" : "application";
            var summary = new WindowSummary(
                WindowId: (int)(w.Hwnd.ToInt64() & 0x7FFFFFFF),
                Type: wType,
                PackageName: w.ProcessName,
                Title: w.Title,
                Layer: topWindows.Count - walkedWindows,
                Active: w.Hwnd == fgHwnd,
                Focused: w.Hwnd == fgHwnd,
                Left: w.Rect.Left,
                Top: w.Rect.Top,
                Right: w.Rect.Right,
                Bottom: w.Rect.Bottom
            );

            bool skipOutput = excludePackages.Contains(w.ProcessName) ||
                              (filterMode == "app" && isChrome);
            if (!skipOutput) summaries.Add(summary);

            bool isFgWin = (w.Hwnd == fgHwnd) ||
                           (wType == "application" && string.Equals(w.ProcessName, fgPkgDetected, StringComparison.OrdinalIgnoreCase));

            if (!perPkgHash.TryGetValue(w.ProcessName, out var pkgSb))
            {
                pkgSb = new StringBuilder(512);
                perPkgHash[w.ProcessName] = pkgSb;
            }

            // Walk foreground window + at most 1 non-occluded secondary window (or taskbar when filter != app)
            bool isOccludedByFg = !isFgWin && fgRect.HasValue && IsMostlyOccluded(w.Rect, fgRect.Value);
            bool shouldWalk = (w.Hwnd == fgHwnd) ||
                              (!foregroundOnly && !skipOutput && !isOccludedByFg && walkedWindows < 2);
            if (shouldWalk && outNodes.Count < maxNodes)
            {
                int winBudget = (w.Hwnd == fgHwnd) ? fgBudgetMs : Math.Min(110, fgBudgetMs / 2);
                try
                {
                    int added = NvdaAccessibilityEngine.WalkWindowHybrid(
                        hwnd: w.Hwnd,
                        windowId: summary.WindowId,
                        windowType: wType,
                        pkg: w.ProcessName,
                        layer: summary.Layer,
                        screenW: screenW,
                        screenH: screenH,
                        maxTextLen: maxTextLen,
                        filterMode: filterMode,
                        skipOutput: skipOutput,
                        isFgAppWindow: isFgWin,
                        seenBounds: seenBounds,
                        keyOcc: keyOcc,
                        hashParts: hashParts,
                        appHashParts: appHashParts,
                        pkgHashParts: pkgSb,
                        outNodes: outNodes,
                        counter: ref counter,
                        maxNodes: maxNodes,
                        budgetMs: winBudget,
                        readDocTextPattern: full,
                        hideSensitive: hide
                    );

                    // Fallback to managed UIA2 only if native COM UIA3+MSAA yielded 0 nodes on foreground window
                    if (added == 0 && w.Hwnd == fgHwnd)
                    {
                        var root = AutomationElement.FromHandle(w.Hwnd);
                        if (root != null)
                        {
                            WalkElement(
                                el: root,
                                windowId: summary.WindowId,
                                windowType: wType,
                                pkg: w.ProcessName,
                                layer: summary.Layer,
                                screenW: screenW,
                                screenH: screenH,
                                maxTextLen: maxTextLen,
                                filterMode: filterMode,
                                skipOutput: skipOutput,
                                isFgAppWindow: isFgWin,
                                seenBounds: seenBounds,
                                keyOcc: keyOcc,
                                hashParts: hashParts,
                                appHashParts: appHashParts,
                                pkgHashParts: pkgSb,
                                outNodes: outNodes,
                                counter: ref counter,
                                path: "0",
                                depth: 0,
                                hideSensitive: hide
                            );
                        }
                    }
                }
                catch { }
                walkedWindows++;
            }
            if (outNodes.Count >= maxNodes) break;
        }

        var focusedNode = outNodes.FirstOrDefault(n => n.Focused);
        var fgPkg = summaries.FirstOrDefault(s => s.Active)?.PackageName
            ?? summaries.FirstOrDefault(s => s.Type == "application")?.PackageName
            ?? fgPkgDetected;

        var winSig = string.Join(";", summaries.Select(s => $"{s.WindowId}:{s.PackageName}:{s.Type}"));
        var screenHash = Sha16($"{fgPkg}|{winSig}|{hashParts}");
        var appHash = Sha16($"{fgPkg}|{appHashParts}");
        var winHashes = perPkgHash.ToDictionary(kv => kv.Key, kv => Sha16($"{kv.Key}|{kv.Value}"));

        // Detect opaque/canvas/game windows where both UIA3 and MSAA returned sparse nodes
        var fgSummary = summaries.FirstOrDefault(s => s.Active && s.Type == "application");
        int fgNodeCount = fgSummary != null
            ? outNodes.Count(n => n.WindowId == fgSummary.WindowId)
            : outNodes.Count(n => n.WindowType == "application");
        bool isLargeFgWin = fgSummary != null &&
                            (fgSummary.Right - fgSummary.Left) >= 200 &&
                            (fgSummary.Bottom - fgSummary.Top) >= 200;
        bool isSparse = isLargeFgWin && fgNodeCount <= 2;

        return new ScreenSnapshot(
            ForegroundPackage: fgPkg,
            Windows: summaries,
            Nodes: outNodes,
            FocusedNode: focusedNode,
            ImeUp: false,
            ScreenHash: screenHash,
            AppHash: appHash,
            WindowHashes: winHashes,
            AccessibilityEngine: NvdaAccessibilityEngine.IsUia3Available ? "nvda_hybrid_uia3_msaa" : "uia2_msaa_fallback",
            AccessibilityCoverage: isSparse ? "sparse" : "full",
            FallbackRecommended: isSparse ? "screenshot_and_tap" : ""
        );
    }

    private sealed record TopWinInfo(IntPtr Hwnd, string ProcessName, string Title, string ClassName, NativeWin32.RECT Rect);

    public static (string ForegroundPackage, string WindowSig, List<WindowSummary> Windows) FastWindowSummary(int screenW, int screenH)
    {
        var fgHwnd = NativeWin32.GetForegroundWindow();
        var fgPkg = fgHwnd != IntPtr.Zero ? NativeWin32.GetProcessNameForWindow(fgHwnd) : "unknown";
        var topWindows = EnumerateTopWindows(fgHwnd, screenW, screenH);
        var summaries = new List<WindowSummary>(topWindows.Count);
        var sigSb = new StringBuilder(256);
        sigSb.Append(fgHwnd.ToInt64()).Append('|').Append(fgPkg).Append('|');
        for (int i = 0; i < topWindows.Count; i++)
        {
            var w = topWindows[i];
            bool isChrome = ChromeClasses.Contains(w.ClassName);
            summaries.Add(new WindowSummary(
                WindowId: (int)(w.Hwnd.ToInt64() & 0x7FFFFFFF),
                Type: isChrome ? "system" : "application",
                PackageName: w.ProcessName,
                Title: w.Title,
                Layer: topWindows.Count - i,
                Active: w.Hwnd == fgHwnd,
                Focused: w.Hwnd == fgHwnd,
                Left: w.Rect.Left, Top: w.Rect.Top, Right: w.Rect.Right, Bottom: w.Rect.Bottom
            ));
            sigSb.Append(w.Hwnd.ToInt64()).Append(':').Append(w.Title).Append(';');
        }
        return (fgPkg, sigSb.ToString(), summaries);
    }

    private static bool IsMostlyOccluded(NativeWin32.RECT candidate, NativeWin32.RECT occluder)
    {
        long area = (long)Math.Max(1, candidate.Width) * Math.Max(1, candidate.Height);
        int ix = Math.Max(0, Math.Min(candidate.Right, occluder.Right) - Math.Max(candidate.Left, occluder.Left));
        int iy = Math.Max(0, Math.Min(candidate.Bottom, occluder.Bottom) - Math.Max(candidate.Top, occluder.Top));
        return ((long)ix * iy) * 100 >= area * 88;
    }

    private static List<TopWinInfo> EnumerateTopWindows(IntPtr fgHwnd, int screenW, int screenH)
    {
        var list = new List<TopWinInfo>();
        NativeWin32.EnumWindows((hWnd, _) =>
        {
            if (!NativeWin32.IsWindowVisible(hWnd) || NativeWin32.IsIconic(hWnd)) return true;
            if (!NativeWin32.GetWindowRect(hWnd, out var r)) return true;
            if (r.Width <= 10 || r.Height <= 10) return true;
            if (r.Right <= 0 || r.Bottom <= 0 || r.Left >= screenW || r.Top >= screenH) return true;

            var cls = NativeWin32.GetWindowClassName(hWnd);
            var title = CleanText(NativeWin32.GetWindowTitle(hWnd));
            if (string.IsNullOrEmpty(title) && !ChromeClasses.Contains(cls) && hWnd != fgHwnd) return true;
            var proc = NativeWin32.GetProcessNameForWindow(hWnd);
            list.Add(new TopWinInfo(hWnd, proc, title, cls, r));
            return list.Count < 25;
        }, IntPtr.Zero);

        // Put foreground window strictly first so it's always layer top for app walking
        list.Sort((a, b) =>
        {
            if (a.Hwnd == fgHwnd) return -1;
            if (b.Hwnd == fgHwnd) return 1;
            return 0;
        });
        return list;
    }

    private static void WalkElement(
        AutomationElement el,
        int windowId,
        string windowType,
        string pkg,
        int layer,
        int screenW,
        int screenH,
        int maxTextLen,
        string filterMode,
        bool skipOutput,
        bool isFgAppWindow,
        HashSet<string> seenBounds,
        Dictionary<string, int> keyOcc,
        StringBuilder hashParts,
        StringBuilder appHashParts,
        StringBuilder pkgHashParts,
        List<IndexedNode> outNodes,
        ref int counter,
        string path,
        int depth,
        bool hideSensitive = true)
    {
        if (depth > 18 || outNodes.Count >= 400) return;

        bool offscreen;
        System.Windows.Rect rect;
        string role, name, automationId, helpText;
        bool isFocused, isPassword, isEnabled;

        try
        {
            var cur = el.Current;
            offscreen = cur.IsOffscreen;
            if (offscreen) return;
            rect = cur.BoundingRectangle;
            if (rect.IsEmpty || double.IsInfinity(rect.Width) || rect.Width <= 0 || rect.Height <= 0)
                return;
            role = (cur.ControlType?.ProgrammaticName ?? "ControlType.Custom").Replace("ControlType.", "");
            name = CleanText(cur.Name);
            automationId = CleanText(cur.AutomationId);
            helpText = CleanText(cur.HelpText);
            isFocused = cur.HasKeyboardFocus;
            isPassword = cur.IsPassword;
            isEnabled = cur.IsEnabled;
        }
        catch
        {
            return;
        }

        int l = (int)Math.Round(rect.Left);
        int t = (int)Math.Round(rect.Top);
        int r = (int)Math.Round(rect.Right);
        int b = (int)Math.Round(rect.Bottom);
        bool inScreen = r > 0 && b > 0 && l < screenW && t < screenH;

        string valueText = "";
        bool editable = false;
        bool clickable = ClickableRoles.Contains(role);
        bool scrollable = false;
        bool moreBelow = false;
        bool moreAbove = false;
        bool isChecked = false;

        try
        {
            if (el.TryGetCurrentPattern(ValuePattern.Pattern, out var vpObj) && vpObj is ValuePattern vp)
            {
                editable = !vp.Current.IsReadOnly && isEnabled && (role is "Edit" or "Document" or "ComboBox");
                valueText = (isPassword && hideSensitive) ? PasswordPlaceholder : CleanText(vp.Current.Value);
            }
        }
        catch { }

        if (!editable && role is "Edit" or "Document")
        {
            editable = isEnabled;
        }

        try
        {
            if (!clickable && el.TryGetCurrentPattern(InvokePattern.Pattern, out _)) clickable = true;
        }
        catch { }

        try
        {
            if (el.TryGetCurrentPattern(TogglePattern.Pattern, out var tpObj) && tpObj is TogglePattern tp)
            {
                clickable = true;
                isChecked = tp.Current.ToggleState == ToggleState.On;
            }
        }
        catch { }

        try
        {
            if (el.TryGetCurrentPattern(SelectionItemPattern.Pattern, out var spObj) && spObj is SelectionItemPattern sp)
            {
                clickable = true;
                if (sp.Current.IsSelected) isChecked = true;
            }
        }
        catch { }

        try
        {
            if (el.TryGetCurrentPattern(ScrollPattern.Pattern, out var scObj) && scObj is ScrollPattern sc)
            {
                scrollable = sc.Current.VerticallyScrollable || sc.Current.HorizontallyScrollable;
                if (sc.Current.VerticallyScrollable)
                {
                    double pct = sc.Current.VerticalScrollPercent;
                    if (pct >= 0)
                    {
                        moreAbove = pct > 1.0;
                        moreBelow = pct < 99.0;
                    }
                }
            }
        }
        catch { }

        bool maskPwd = isPassword && hideSensitive;
        string rawText = maskPwd ? PasswordPlaceholder : (!string.IsNullOrEmpty(valueText) ? valueText : name);
        string rawDesc = (!string.IsNullOrEmpty(valueText) && !string.IsNullOrEmpty(name) && name != valueText) ? name : helpText;
        string hint = (editable && string.IsNullOrEmpty(valueText) && !string.IsNullOrEmpty(name)) ? name : "";
        if (!maskPwd && editable && string.IsNullOrEmpty(valueText)) rawText = "";

        bool isInteractive = clickable || editable || scrollable || isFocused;
        bool meaningful = inScreen && (!string.IsNullOrEmpty(rawText) || !string.IsNullOrEmpty(rawDesc) || !string.IsNullOrEmpty(hint) || isInteractive);

        bool passesFilter = filterMode switch
        {
            "clickable" => clickable,
            "interactive" => isInteractive,
            _ => true
        };

        if (meaningful)
        {
            string dedup = $"{windowId}:{role}:{l},{t},{r},{b}:{Take(rawText, 40)}:{Take(rawDesc, 40)}";
            if (seenBounds.Add(dedup))
            {
                string hashLine = $"{windowId}:{role}:{Take(rawText, 200)}:{rawText.Length}:{Take(rawDesc, 200)}:{l},{t},{r},{b}:{isChecked}:{isFocused}\n";
                hashParts.Append(hashLine);
                pkgHashParts.Append(hashLine);
                if (isFgAppWindow) appHashParts.Append(hashLine);

                if (!skipOutput && passesFilter)
                {
                    string baseKey = !string.IsNullOrEmpty(automationId)
                        ? $"{pkg}#{automationId}"
                        : $"{pkg}@{role}#{Sha8($"{role}|{Take(rawText, 60)}|{Take(rawDesc, 60)}|{path}")}";
                    keyOcc.TryGetValue(baseKey, out int occ);
                    keyOcc[baseKey] = occ + 1;
                    string stableKey = occ == 0 ? baseKey : $"{baseKey}[{occ}]";

                    counter++;
                    int cx = (Math.Max(0, l) + Math.Min(screenW, r)) / 2;
                    int cy = (Math.Max(0, t) + Math.Min(screenH, b)) / 2;

                    outNodes.Add(new IndexedNode(
                        Id: counter,
                        Key: stableKey,
                        WindowId: windowId,
                        WindowType: windowType,
                        PackageName: pkg,
                        Layer: layer,
                        Role: role,
                        Text: Take(rawText, maxTextLen),
                        TextLength: rawText.Length,
                        Desc: Take(rawDesc, maxTextLen),
                        Hint: Take(hint, 200),
                        ViewId: automationId,
                        Left: l, Top: t, Right: r, Bottom: b,
                        Cx: cx, Cy: cy,
                        Clickable: clickable,
                        Editable: editable,
                        Scrollable: scrollable,
                        MoreBelow: moreBelow,
                        MoreAbove: moreAbove,
                        ItemCount: -1,
                        Checked: isChecked,
                        Focused: isFocused,
                        IsPassword: isPassword
                    ));
                }
            }
        }

        // Traverse children using TreeWalker.ControlViewWalker (fast & skips raw noise)
        try
        {
            var walker = TreeWalker.ControlViewWalker;
            var child = walker.GetFirstChild(el);
            int idx = 0;
            while (child != null && idx < 120 && outNodes.Count < 400)
            {
                WalkElement(
                    child, windowId, windowType, pkg, layer, screenW, screenH,
                    maxTextLen, filterMode, skipOutput, isFgAppWindow, seenBounds,
                    keyOcc, hashParts, appHashParts, pkgHashParts, outNodes,
                    ref counter, $"{path}.{idx}", depth + 1, hideSensitive
                );
                child = walker.GetNextSibling(child);
                idx++;
            }
        }
        catch { }
    }

    public static AutomationElement? FindMatchingElement(IndexedNode target)
    {
        try
        {
            // Fast path: hit-test directly at target center!
            var atPt = AutomationElement.FromPoint(new System.Windows.Point(target.Cx, target.Cy));
            if (atPt != null && MatchesNode(atPt, target)) return atPt;

            // Check focused element if it matches
            var foc = AutomationElement.FocusedElement;
            if (foc != null && MatchesNode(foc, target)) return foc;

            // Search foreground window by AutomationId or Name
            var fg = NativeWin32.GetForegroundWindow();
            if (fg != IntPtr.Zero)
            {
                var root = AutomationElement.FromHandle(fg);
                if (root != null)
                {
                    if (!string.IsNullOrEmpty(target.ViewId))
                    {
                        var byId = root.FindFirst(TreeScope.Descendants, new PropertyCondition(AutomationElement.AutomationIdProperty, target.ViewId));
                        if (byId != null && MatchesNode(byId, target)) return byId;
                    }
                    if (!string.IsNullOrEmpty(target.Text))
                    {
                        var byName = root.FindFirst(TreeScope.Descendants, new PropertyCondition(AutomationElement.NameProperty, target.Text));
                        if (byName != null && MatchesNode(byName, target)) return byName;
                    }
                }
            }
        }
        catch { }
        return null;
    }

    private static bool MatchesNode(AutomationElement el, IndexedNode target)
    {
        try
        {
            var cur = el.Current;
            var role = (cur.ControlType?.ProgrammaticName ?? "ControlType.Custom").Replace("ControlType.", "");
            if (!string.Equals(role, target.Role, StringComparison.OrdinalIgnoreCase)) return false;
            var rect = cur.BoundingRectangle;
            if (rect.IsEmpty) return false;
            bool boundsClose = Math.Abs((int)Math.Round(rect.Left) - target.Left) <= 6 &&
                               Math.Abs((int)Math.Round(rect.Top) - target.Top) <= 6 &&
                               Math.Abs((int)Math.Round(rect.Right) - target.Right) <= 6 &&
                               Math.Abs((int)Math.Round(rect.Bottom) - target.Bottom) <= 6;
            if (!boundsClose) return false;

            string liveText = "";
            try
            {
                if (el.TryGetCurrentPattern(ValuePattern.Pattern, out var vpObj) && vpObj is ValuePattern vp)
                    liveText = CleanText(vp.Current.Value);
            }
            catch { }
            if (string.IsNullOrEmpty(liveText) && !target.Editable)
                liveText = CleanText(cur.Name);

            return TreeGuard.MatchesCapturedText(liveText, target.Text, target.TextLength);
        }
        catch
        {
            return false;
        }
    }

    public static string ReadRealValue(AutomationElement el, out bool isPassword)
    {
        isPassword = false;
        try
        {
            isPassword = el.Current.IsPassword;
            if (el.TryGetCurrentPattern(ValuePattern.Pattern, out var vpObj) && vpObj is ValuePattern vp)
                return CleanText(vp.Current.Value);
            return CleanText(el.Current.Name);
        }
        catch
        {
            return "";
        }
    }

    private static string Take(string s, int n) => s.Length <= n ? s : s[..n];

    private static string Sha16(string s)
    {
        var hash = SHA256.HashData(Encoding.UTF8.GetBytes(s));
        return Convert.ToHexString(hash[..8]).ToLowerInvariant();
    }

    public static string Sha8(string s)
    {
        var hash = SHA256.HashData(Encoding.UTF8.GetBytes(s));
        return Convert.ToHexString(hash[..4]).ToLowerInvariant();
    }
}
