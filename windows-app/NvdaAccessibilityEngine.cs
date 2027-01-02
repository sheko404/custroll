using System.Collections.Concurrent;
using System.Diagnostics;
using System.Runtime.InteropServices;
using System.Text;
using Accessibility;

namespace Custroll.Windows;

/// <summary>
/// High-speed NVDA-inspired Windows Accessibility Engine (zero external NuGet dependencies):
/// 1. Wakes up Chromium / Electron / Firefox / WebView2 accessibility providers via non-blocking
///    WM_GETOBJECT (OBJID_CLIENT) on top-level & render HWNDs (cached per HWND).
/// 2. Uses native COM UI Automation v3 (CUIAutomation8) with a LEAN single-IPC bulk CacheRequest
///    (TreeScope_Element | TreeScope_Children -> GetCachedChildren) + leaf-role skipping + hard
///    per-window Stopwatch time budgets so snapshots complete in ~20-180ms instead of 3-5 seconds.
/// 3. Avoids forcing cross-process LegacyIAccessible MSAA bridges on every UIA node; instead uses
///    MSAA (oleacc.dll IAccessible + AccessibleChildren) selectively when UIA3 yields sparse nodes
///    or during semantic action fallback.
/// 4. Executes clicks & text entry via NVDA's full semantic cascade (UIA3 Invoke/Toggle/SelectionItem/
///    ExpandCollapse/LegacyIAccessible.DoDefaultAction -> MSAA accDoDefaultAction -> mouse fallback).
/// </summary>
public static class NvdaAccessibilityEngine
{
    // =========================================================================
    // SDK-verified UIA3 Property, Pattern, and ControlType IDs (Win11 SDK 26100)
    // =========================================================================
    private const int UIA_InvokePatternId = 10000;
    private const int UIA_ValuePatternId = 10002;
    private const int UIA_ScrollPatternId = 10004;
    private const int UIA_ExpandCollapsePatternId = 10005;
    private const int UIA_SelectionItemPatternId = 10010;
    private const int UIA_TextPatternId = 10014;
    private const int UIA_TogglePatternId = 10015;
    private const int UIA_LegacyIAccessiblePatternId = 10018;

    private const int UIA_BoundingRectanglePropertyId = 30001;
    private const int UIA_ControlTypePropertyId = 30003;
    private const int UIA_NamePropertyId = 30005;
    private const int UIA_HasKeyboardFocusPropertyId = 30008;
    private const int UIA_IsEnabledPropertyId = 30010;
    private const int UIA_AutomationIdPropertyId = 30011;
    private const int UIA_HelpTextPropertyId = 30013;
    private const int UIA_IsPasswordPropertyId = 30019;
    private const int UIA_IsOffscreenPropertyId = 30022;
    private const int UIA_IsExpandCollapsePatternAvailablePropertyId = 30028;
    private const int UIA_IsInvokePatternAvailablePropertyId = 30031;
    private const int UIA_IsSelectionItemPatternAvailablePropertyId = 30036;
    private const int UIA_IsTextPatternAvailablePropertyId = 30040;
    private const int UIA_IsTogglePatternAvailablePropertyId = 30041;
    private const int UIA_IsValuePatternAvailablePropertyId = 30043;
    private const int UIA_ValueValuePropertyId = 30045;
    private const int UIA_ValueIsReadOnlyPropertyId = 30046;
    private const int UIA_ScrollVerticalScrollPercentPropertyId = 30055;
    private const int UIA_ScrollHorizontallyScrollablePropertyId = 30057;
    private const int UIA_ScrollVerticallyScrollablePropertyId = 30058;
    private const int UIA_SelectionItemIsSelectedPropertyId = 30079;
    private const int UIA_ToggleToggleStatePropertyId = 30086;
    private const int UIA_LegacyIAccessibleValuePropertyId = 30093;
    private const int UIA_AriaRolePropertyId = 30101;

    private const int TreeScope_Element = 1;
    private const int TreeScope_Children = 2;
    private const int TreeScope_ElementAndChildren = 3;

    // MSAA state bitflags
    private const int STATE_SYSTEM_UNAVAILABLE = 0x00000001;
    private const int STATE_SYSTEM_SELECTED = 0x00000002;
    private const int STATE_SYSTEM_FOCUSED = 0x00000004;
    private const int STATE_SYSTEM_CHECKED = 0x00000010;
    private const int STATE_SYSTEM_READONLY = 0x00000040;
    private const int STATE_SYSTEM_INVISIBLE = 0x00008000;
    private const int STATE_SYSTEM_OFFSCREEN = 0x00010000;
    private const int STATE_SYSTEM_PROTECTED = 0x20000000;
    private const int STATE_SYSTEM_LINKED = 0x00400000;
    private const int SELFLAG_TAKEFOCUS = 1;

    private static readonly Guid CLSID_CUIAutomation8 = new("e22ad333-b25f-460c-83d0-0581107395c9");
    private static readonly Guid CLSID_CUIAutomation = new("ff48dba4-60ef-4201-aa87-54103eef594e");
    private static readonly Guid IID_IAccessible = new("618736E0-3C3D-11CF-810C-00AA00389B71");

    private static readonly string[] LazyA11yChildClassHints =
    {
        "Chrome_RenderWidgetHostHWND",
        "Intermediate D3D Window",
        "MozillaWindowClass",
        "MozillaCompositorWindowClass",
        "Internet Explorer_Server",
        "DirectUIHWND",
        "WebView",
        "CEF-OSC-WIDGET",
        "Scintilla",
        "wxWindow",
        "QWidget",
        "SunAwt"
    };

    private static readonly HashSet<string> ClickableRoles = new(StringComparer.OrdinalIgnoreCase)
    {
        "Button", "Hyperlink", "Link", "MenuItem", "TabItem", "ListItem", "CheckBox",
        "RadioButton", "SplitButton", "ComboBox", "TreeItem", "DataItem", "MenuButton"
    };

    // Leaf UIA control types that never have meaningful interactive descendants -> skip child RPCs!
    private static bool IsLeafControlType(int ct) => ct is
        50000 /* Button */ or
        50002 /* CheckBox */ or
        50004 /* Edit */ or
        50005 /* Hyperlink */ or
        50006 /* Image */ or
        50012 /* ProgressBar */ or
        50013 /* RadioButton */ or
        50014 /* ScrollBar */ or
        50015 /* Slider */ or
        50020 /* Text */ or
        50022 /* ToolTip */ or
        50027 /* Thumb */ or
        50038 /* Separator */;

    private static readonly ConcurrentDictionary<IntPtr, long> WokenHwnds = new();

    private static readonly object UiaLock = new();
    private static IUIAutomation? _uia;
    private static IUIAutomationCacheRequest? _bulkChildCacheReq;
    private static bool _uiaInitFailed;

    public static bool IsUia3Available
    {
        get
        {
            EnsureUia3();
            return _uia != null;
        }
    }

    // =========================================================================
    // Public Entry Points
    // =========================================================================

    /// <summary>
    /// Wakes Chromium, Electron, Firefox, WebView2, and legacy MSAA providers on the window
    /// and its embedded render child HWNDs (fast 30ms timeout, cached for 60s per HWND).
    /// </summary>
    public static void WakeAccessibilityProviders(IntPtr topHwnd)
    {
        if (topHwnd == IntPtr.Zero) return;
        long now = DateTimeOffset.UtcNow.ToUnixTimeMilliseconds();
        if (WokenHwnds.TryGetValue(topHwnd, out long lastMs) && now - lastMs < 60_000)
            return;
        WokenHwnds[topHwnd] = now;
        if (WokenHwnds.Count > 256) WokenHwnds.Clear();

        SendWakeProbe(topHwnd);
        try
        {
            int probed = 0;
            NativeWin32.EnumChildWindows(topHwnd, (childHwnd, _) =>
            {
                if (probed >= 6) return false;
                var cls = NativeWin32.GetWindowClassName(childHwnd);
                foreach (var hint in LazyA11yChildClassHints)
                {
                    if (cls.Contains(hint, StringComparison.OrdinalIgnoreCase))
                    {
                        SendWakeProbe(childHwnd);
                        probed++;
                        break;
                    }
                }
                return true;
            }, IntPtr.Zero);
        }
        catch { }
    }

    private static void SendWakeProbe(IntPtr hwnd)
    {
        try
        {
            NativeWin32.SendMessageTimeout(
                hwnd,
                NativeWin32.WM_GETOBJECT,
                UIntPtr.Zero,
                new IntPtr(NativeWin32.OBJID_CLIENT),
                NativeWin32.SMTO_ABORTIFHUNG,
                30,
                out _);
        }
        catch { }
    }

    /// <summary>
    /// High-speed NVDA hybrid walk with bulk child caching (TreeScope_Element | TreeScope_Children),
    /// leaf-role skipping, and a strict per-window time budget.
    /// </summary>
    public static int WalkWindowHybrid(
        IntPtr hwnd,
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
        int maxNodes = 320,
        int budgetMs = 350,
        bool readDocTextPattern = false,
        bool hideSensitive = true)
    {
        var sw = Stopwatch.StartNew();
        WakeAccessibilityProviders(hwnd);

        int beforeCount = outNodes.Count;
        int localCounter = counter;

        RunOnMta(() =>
        {
            EnsureUia3();
            if (_uia != null && _bulkChildCacheReq != null)
            {
                try
                {
                    var root = hwnd == IntPtr.Zero
                        ? _uia.GetRootElementBuildCache(_bulkChildCacheReq)
                        : _uia.ElementFromHandleBuildCache(hwnd, _bulkChildCacheReq);
                    if (root != null)
                    {
                        WalkUia3Bulk(
                            root, windowId, windowType, pkg, layer, screenW, screenH,
                            maxTextLen, filterMode, skipOutput, isFgAppWindow,
                            seenBounds, keyOcc, hashParts, appHashParts, pkgHashParts,
                            outNodes, ref localCounter, "0", 0, maxNodes, budgetMs, readDocTextPattern, sw,
                            childrenAlreadyCached: true, hideSensitive: hideSensitive);
                    }
                }
                catch { }
            }
        });

        int uiaAdded = outNodes.Count - beforeCount;

        // NVDA MSAA/IAccessible augmentation ONLY when UIA3 yielded sparse content (< 3 nodes) and time remains
        if (hwnd != IntPtr.Zero && uiaAdded < 3 && outNodes.Count < maxNodes && sw.ElapsedMilliseconds < budgetMs)
        {
            WalkMsaaWindowAndChildren(
                hwnd, windowId, windowType, pkg, layer, screenW, screenH,
                maxTextLen, filterMode, skipOutput, isFgAppWindow,
                seenBounds, keyOcc, hashParts, appHashParts, pkgHashParts,
                outNodes, ref localCounter, maxNodes, budgetMs, sw, hideSensitive);
        }

        counter = localCounter;
        return outNodes.Count - beforeCount;
    }

    public sealed record SemanticInvokeResult(bool Invoked, string Method, bool FoundLiveElement);

    public static SemanticInvokeResult TryInvokeElement(IndexedNode target)
    {
        return RunOnMta(() =>
        {
            EnsureUia3();
            if (_uia != null)
            {
                try
                {
                    var el = FindLiveUia3Element(target);
                    if (el != null)
                    {
                        try
                        {
                            var p = el.GetCurrentPattern(UIA_InvokePatternId);
                            if (p is IUIAutomationInvokePattern inv)
                            {
                                inv.Invoke();
                                return new SemanticInvokeResult(true, "uia3_invoke", true);
                            }
                        }
                        catch { }

                        try
                        {
                            var p = el.GetCurrentPattern(UIA_TogglePatternId);
                            if (p is IUIAutomationTogglePattern tog)
                            {
                                tog.Toggle();
                                return new SemanticInvokeResult(true, "uia3_toggle", true);
                            }
                        }
                        catch { }

                        try
                        {
                            var p = el.GetCurrentPattern(UIA_SelectionItemPatternId);
                            if (p is IUIAutomationSelectionItemPattern sel)
                            {
                                sel.Select();
                                return new SemanticInvokeResult(true, "uia3_select", true);
                            }
                        }
                        catch { }

                        try
                        {
                            var p = el.GetCurrentPattern(UIA_ExpandCollapsePatternId);
                            if (p is IUIAutomationExpandCollapsePattern exp)
                            {
                                int state = exp.CurrentExpandCollapseState;
                                if (state == 0) exp.Expand();
                                else exp.Collapse();
                                return new SemanticInvokeResult(true, "uia3_expand_collapse", true);
                            }
                        }
                        catch { }

                        try
                        {
                            var p = el.GetCurrentPattern(UIA_LegacyIAccessiblePatternId);
                            if (p is IUIAutomationLegacyIAccessiblePattern leg)
                            {
                                leg.DoDefaultAction();
                                return new SemanticInvokeResult(true, "uia3_legacy_iaccessible_action", true);
                            }
                        }
                        catch { }

                        return new SemanticInvokeResult(false, "uia3_found_no_pattern", true);
                    }
                }
                catch { }
            }

            try
            {
                if (AccessibleObjectFromPoint(new TAGPOINT { x = target.Cx, y = target.Cy }, out var acc, out var childVar) == 0 && acc != null)
                {
                    object childId = childVar ?? 0;
                    string? defAction = null;
                    try { defAction = acc.get_accDefaultAction(childId); } catch { }
                    if (!string.IsNullOrWhiteSpace(defAction))
                    {
                        acc.accDoDefaultAction(childId);
                        return new SemanticInvokeResult(true, "msaa_iaccessible_action", true);
                    }
                    return new SemanticInvokeResult(false, "msaa_found_no_action", true);
                }
            }
            catch { }

            return new SemanticInvokeResult(false, "not_found", false);
        }, new SemanticInvokeResult(false, "timeout", false));
    }

    public sealed record SemanticSetTextResult(bool Applied, bool Verified, bool IsMasked, string ActualAfter, string Method, bool FoundLiveElement);

    public static SemanticSetTextResult TrySetText(IndexedNode? target, string text, bool clearFirst, bool isFast)
    {
        return RunOnMta(() =>
        {
            EnsureUia3();
            IUIAutomationElement? el = null;
            if (_uia != null)
            {
                try
                {
                    el = target != null ? FindLiveUia3Element(target) : _uia.GetFocusedElement();
                }
                catch { }
            }

            if (el != null)
            {
                // NOTE: Do NOT call synchronous el.SetFocus() before ValuePattern.SetValue!
                // On Win32/WinForms/Electron Edit controls, ValuePattern.SetValue sets text directly via
                // WM_SETTEXT without needing focus, whereas cross-thread SetFocus() can deadlock or stall
                // when the target window is not the foreground window!
                try
                {
                    var vpObj = el.GetCurrentPattern(UIA_ValuePatternId);
                    if (vpObj is IUIAutomationValuePattern vp && vp.CurrentIsReadOnly == 0)
                    {
                        string existing = UiTreeParser.CleanText(vp.CurrentValue);
                        string finalText = clearFirst ? text : (existing + text);
                        vp.SetValue(finalText);
                        Thread.Sleep(isFast ? 20 : 50);
                        string after = ReadUia3ElementText(el, out bool isMasked);
                        bool passed = string.IsNullOrEmpty(finalText)
                            ? string.IsNullOrEmpty(after)
                            : isMasked
                                ? TreeGuard.VerifyMaskedLength(finalText, after, false, allowAppend: false)
                                : after == finalText || after.Contains(text, StringComparison.Ordinal);
                        if (passed)
                            return new SemanticSetTextResult(true, !isMasked, isMasked, isMasked ? UiTreeParser.PasswordPlaceholder : after, "UIA3_VALUE_PATTERN", true);
                    }
                }
                catch { }

                try
                {
                    var legObj = el.GetCurrentPattern(UIA_LegacyIAccessiblePatternId);
                    if (legObj is IUIAutomationLegacyIAccessiblePattern leg)
                    {
                        string existing = ReadUia3ElementText(el, out _);
                        string finalText = clearFirst ? text : (existing + text);
                        leg.SetValue(finalText);
                        Thread.Sleep(isFast ? 20 : 50);
                        string after = ReadUia3ElementText(el, out bool isMasked);
                        bool passed = string.IsNullOrEmpty(finalText)
                            ? string.IsNullOrEmpty(after)
                            : isMasked
                                ? TreeGuard.VerifyMaskedLength(finalText, after, false, allowAppend: false)
                                : after == finalText || after.Contains(text, StringComparison.Ordinal);
                        if (passed)
                            return new SemanticSetTextResult(true, !isMasked, isMasked, isMasked ? UiTreeParser.PasswordPlaceholder : after, "UIA3_LEGACY_IACCESSIBLE", true);
                    }
                }
                catch { }

                // Only call SetFocus() if ValuePattern & LegacyIAccessible didn't apply (so clipboard/SendInput fallback can type into it)
                try { el.SetFocus(); } catch { }
                return new SemanticSetTextResult(false, false, false, "", "uia3_focused", true);
            }

            if (target != null)
            {
                try
                {
                    if (AccessibleObjectFromPoint(new TAGPOINT { x = target.Cx, y = target.Cy }, out var acc, out var childVar) == 0 && acc != null)
                    {
                        object cid = childVar ?? 0;
                        try { acc.accSelect(SELFLAG_TAKEFOCUS, cid); } catch { }
                        try
                        {
                            string existing = UiTreeParser.CleanText(acc.get_accValue(cid));
                            string finalText = clearFirst ? text : (existing + text);
                            acc.set_accValue(cid, finalText);
                            Thread.Sleep(isFast ? 20 : 50);
                            string after = UiTreeParser.CleanText(acc.get_accValue(cid));
                            if (after == finalText || (!string.IsNullOrEmpty(text) && after.Contains(text, StringComparison.Ordinal)))
                                return new SemanticSetTextResult(true, true, false, after, "MSAA_IACCESSIBLE_VALUE", true);
                        }
                        catch { }
                        return new SemanticSetTextResult(false, false, false, "", "msaa_focused", true);
                    }
                }
                catch { }
            }

            return new SemanticSetTextResult(false, false, false, "", "not_found", false);
        }, new SemanticSetTextResult(false, false, false, "", "timeout", false));
    }

    public static bool FocusElement(IndexedNode target)
    {
        return RunOnMta(() =>
        {
            EnsureUia3();
            if (_uia != null)
            {
                try
                {
                    var el = FindLiveUia3Element(target);
                    if (el != null)
                    {
                        el.SetFocus();
                        return true;
                    }
                }
                catch { }
            }
            try
            {
                if (AccessibleObjectFromPoint(new TAGPOINT { x = target.Cx, y = target.Cy }, out var acc, out var childVar) == 0 && acc != null)
                {
                    acc.accSelect(SELFLAG_TAKEFOCUS, childVar ?? 0);
                    return true;
                }
            }
            catch { }
            return false;
        }, false);
    }

    public static bool ElementExistsLive(IndexedNode target)
    {
        return RunOnMta(() =>
        {
            EnsureUia3();
            if (_uia != null)
            {
                try { if (FindLiveUia3Element(target) != null) return true; } catch { }
            }
            try
            {
                if (AccessibleObjectFromPoint(new TAGPOINT { x = target.Cx, y = target.Cy }, out var acc, out _) == 0 && acc != null)
                    return true;
            }
            catch { }
            return false;
        }, false);
    }

    // =========================================================================
    // Ultra-Fast Bulk-Cached UIA3 Tree Walker (TreeScope_Element | TreeScope_Children)
    // =========================================================================

    private static void EnsureUia3()
    {
        if (_uia != null || _uiaInitFailed) return;
        lock (UiaLock)
        {
            if (_uia != null || _uiaInitFailed) return;
            try
            {
                var t = Type.GetTypeFromCLSID(CLSID_CUIAutomation8) ?? Type.GetTypeFromCLSID(CLSID_CUIAutomation);
                if (t == null) { _uiaInitFailed = true; return; }
                object? obj = null;
                try { obj = Activator.CreateInstance(t); }
                catch
                {
                    var tFallback = Type.GetTypeFromCLSID(CLSID_CUIAutomation);
                    if (tFallback != null) obj = Activator.CreateInstance(tFallback);
                }
                if (obj is not IUIAutomation uia) { _uiaInitFailed = true; return; }

                // Lean, fast native-UIA3 CacheRequest (NO slow LegacyIAccessible bridge properties!)
                // TreeScope = Element | Children fetches a parent + ALL direct children in 1 single COM RPC!
                var req = uia.CreateCacheRequest();
                req.TreeScope = TreeScope_ElementAndChildren;
                req.TreeFilter = uia.ControlViewCondition;
                int[] props =
                {
                    UIA_BoundingRectanglePropertyId,
                    UIA_ControlTypePropertyId,
                    UIA_NamePropertyId,
                    UIA_HasKeyboardFocusPropertyId,
                    UIA_IsEnabledPropertyId,
                    UIA_AutomationIdPropertyId,
                    UIA_HelpTextPropertyId,
                    UIA_IsPasswordPropertyId,
                    UIA_IsOffscreenPropertyId,
                    UIA_IsExpandCollapsePatternAvailablePropertyId,
                    UIA_IsInvokePatternAvailablePropertyId,
                    UIA_IsSelectionItemPatternAvailablePropertyId,
                    UIA_IsTextPatternAvailablePropertyId,
                    UIA_IsTogglePatternAvailablePropertyId,
                    UIA_IsValuePatternAvailablePropertyId,
                    UIA_ValueValuePropertyId,
                    UIA_ValueIsReadOnlyPropertyId,
                    UIA_ScrollVerticalScrollPercentPropertyId,
                    UIA_ScrollHorizontallyScrollablePropertyId,
                    UIA_ScrollVerticallyScrollablePropertyId,
                    UIA_SelectionItemIsSelectedPropertyId,
                    UIA_ToggleToggleStatePropertyId,
                    UIA_AriaRolePropertyId
                };
                foreach (int pid in props)
                {
                    try { req.AddProperty(pid); } catch { }
                }

                _uia = uia;
                _bulkChildCacheReq = req;
            }
            catch
            {
                _uiaInitFailed = true;
            }
        }
    }

    private static void WalkUia3Bulk(
        IUIAutomationElement el,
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
        int maxNodes,
        int budgetMs,
        bool readDocTextPattern,
        Stopwatch sw,
        bool childrenAlreadyCached,
        bool hideSensitive = true)
    {
        if (depth > 18 || outNodes.Count >= maxNodes || sw.ElapsedMilliseconds >= budgetMs) return;

        TAGRECT rect;
        int controlTypeId;
        string name, automationId, helpText, ariaRole;
        bool isFocused, isPassword, isEnabled;

        try
        {
            if (el.CachedIsOffscreen != 0) return;

            rect = el.CachedBoundingRectangle;
            int w = rect.right - rect.left;
            int h = rect.bottom - rect.top;
            if (w <= 0 || h <= 0) return;

            controlTypeId = el.CachedControlType;
            name = UiTreeParser.CleanText(el.CachedName);
            automationId = UiTreeParser.CleanText(el.CachedAutomationId);
            helpText = UiTreeParser.CleanText(el.CachedHelpText);
            ariaRole = UiTreeParser.CleanText(el.CachedAriaRole);
            isFocused = el.CachedHasKeyboardFocus != 0;
            isPassword = el.CachedIsPassword != 0;
            isEnabled = el.CachedIsEnabled != 0;
        }
        catch
        {
            return;
        }

        // Skip entire offscreen subtrees cleanly (huge speedup for long virtualized lists/pages!)
        if (rect.right <= 0 || rect.bottom <= 0 || rect.left >= screenW || rect.top >= screenH)
            return;

        string role = MapControlType(controlTypeId, ariaRole);

        bool maskPwd = isPassword && hideSensitive;
        string valueText = maskPwd ? UiTreeParser.PasswordPlaceholder : UiTreeParser.CleanText(GetCachedString(el, UIA_ValueValuePropertyId));
        bool hasValuePat = GetCachedBool(el, UIA_IsValuePatternAvailablePropertyId);
        bool valueReadOnly = GetCachedBool(el, UIA_ValueIsReadOnlyPropertyId);
        bool hasInvoke = GetCachedBool(el, UIA_IsInvokePatternAvailablePropertyId);
        bool hasToggle = GetCachedBool(el, UIA_IsTogglePatternAvailablePropertyId);
        bool hasSelItem = GetCachedBool(el, UIA_IsSelectionItemPatternAvailablePropertyId);
        bool hasExpand = GetCachedBool(el, UIA_IsExpandCollapsePatternAvailablePropertyId);
        bool hasTextPat = GetCachedBool(el, UIA_IsTextPatternAvailablePropertyId);

        // Only query TextPattern on non-masked Edit controls (or focused/explicit full Document) while under half budget
        if (!maskPwd && string.IsNullOrEmpty(valueText) && hasTextPat &&
            (role == "Edit" || (readDocTextPattern && role == "Document" && isFocused)) &&
            sw.ElapsedMilliseconds < budgetMs / 2)
        {
            try
            {
                var tpObj = el.GetCurrentPattern(UIA_TextPatternId);
                if (tpObj is IUIAutomationTextPattern tp)
                {
                    var range = tp.DocumentRange;
                    if (range != null)
                        valueText = UiTreeParser.CleanText(range.GetText(Math.Min(maxTextLen, 2000)));
                }
            }
            catch { }
        }

        bool editable = (hasValuePat && !valueReadOnly && isEnabled && (role is "Edit" or "Document" or "ComboBox"))
                        || (!hasValuePat && isEnabled && (role is "Edit" or "Document"));
        bool clickable = ClickableRoles.Contains(role) || hasInvoke || hasToggle || hasSelItem || hasExpand;
        bool isChecked = (hasToggle && GetCachedInt(el, UIA_ToggleToggleStatePropertyId) == 1)
                         || (hasSelItem && GetCachedBool(el, UIA_SelectionItemIsSelectedPropertyId));

        bool vScroll = GetCachedBool(el, UIA_ScrollVerticallyScrollablePropertyId);
        bool hScroll = GetCachedBool(el, UIA_ScrollHorizontallyScrollablePropertyId);
        bool scrollable = vScroll || hScroll;
        bool moreAbove = false, moreBelow = false;
        if (vScroll)
        {
            double pct = GetCachedDouble(el, UIA_ScrollVerticalScrollPercentPropertyId, -1.0);
            if (pct >= 0)
            {
                moreAbove = pct > 1.0;
                moreBelow = pct < 99.0;
            }
        }

        string rawText = maskPwd ? UiTreeParser.PasswordPlaceholder : (!string.IsNullOrEmpty(valueText) ? valueText : name);
        string rawDesc = (!string.IsNullOrEmpty(valueText) && !string.IsNullOrEmpty(name) && name != valueText) ? name : helpText;
        string hint = (editable && string.IsNullOrEmpty(valueText) && !string.IsNullOrEmpty(name)) ? name : "";
        if (!maskPwd && editable && string.IsNullOrEmpty(valueText)) rawText = "";

        EmitNodeIfMeaningful(
            windowId, windowType, pkg, layer, role, rawText, rawDesc, hint, automationId,
            rect.left, rect.top, rect.right, rect.bottom, screenW, screenH, maxTextLen,
            filterMode, skipOutput, isFgAppWindow, clickable, editable, scrollable,
            moreBelow, moreAbove, isChecked, isFocused, isPassword,
            source: "uia3", ariaRole: ariaRole, defaultAction: "",
            seenBounds, keyOcc, hashParts, appHashParts, pkgHashParts, outNodes, ref counter, path, hideSensitive);

        // Skip child traversal completely for leaf control types (Button, Text, Edit, CheckBox, Image, etc.)
        if (IsLeafControlType(controlTypeId)) return;
        if (depth >= 18 || outNodes.Count >= maxNodes || sw.ElapsedMilliseconds >= budgetMs) return;

        // Fetch children in ONE bulk COM call via GetCachedChildren (or BuildUpdatedCache once for containers)
        try
        {
            IUIAutomationElement container = childrenAlreadyCached ? el : el.BuildUpdatedCache(_bulkChildCacheReq!);
            var children = container.GetCachedChildren();
            if (children == null) return;
            int len = Math.Min(children.Length, 100);
            for (int i = 0; i < len && outNodes.Count < maxNodes && sw.ElapsedMilliseconds < budgetMs; i++)
            {
                var child = children.GetElement(i);
                if (child == null) continue;
                WalkUia3Bulk(
                    child, windowId, windowType, pkg, layer, screenW, screenH,
                    maxTextLen, filterMode, skipOutput, isFgAppWindow, seenBounds,
                    keyOcc, hashParts, appHashParts, pkgHashParts, outNodes,
                    ref counter, $"{path}.{i}", depth + 1, maxNodes, budgetMs, readDocTextPattern, sw,
                    childrenAlreadyCached: false, hideSensitive: hideSensitive);
            }
        }
        catch { }
    }

    // =========================================================================
    // NVDA MSAA (oleacc.dll IAccessible) Selective Fallback Walker
    // =========================================================================

    private static void WalkMsaaWindowAndChildren(
        IntPtr topHwnd,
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
        int maxNodes,
        int budgetMs,
        Stopwatch sw,
        bool hideSensitive = true)
    {
        WalkMsaaHwnd(
            topHwnd, windowId, windowType, pkg, layer, screenW, screenH,
            maxTextLen, filterMode, skipOutput, isFgAppWindow,
            seenBounds, keyOcc, hashParts, appHashParts, pkgHashParts,
            outNodes, ref counter, "msaa", 0, maxNodes, budgetMs, sw, hideSensitive);

        if (outNodes.Count >= maxNodes || sw.ElapsedMilliseconds >= budgetMs) return;

        var childHwnds = new List<IntPtr>();
        try
        {
            NativeWin32.EnumChildWindows(topHwnd, (ch, _) =>
            {
                if (NativeWin32.IsWindowVisible(ch)) childHwnds.Add(ch);
                return childHwnds.Count < 10;
            }, IntPtr.Zero);
        }
        catch { }

        for (int i = 0; i < childHwnds.Count && outNodes.Count < maxNodes && sw.ElapsedMilliseconds < budgetMs; i++)
        {
            WalkMsaaHwnd(
                childHwnds[i], windowId, windowType, pkg, layer, screenW, screenH,
                maxTextLen, filterMode, skipOutput, isFgAppWindow,
                seenBounds, keyOcc, hashParts, appHashParts, pkgHashParts,
                outNodes, ref counter, $"msaa.c{i}", 0, maxNodes, budgetMs, sw, hideSensitive);
        }
    }

    private static void WalkMsaaHwnd(
        IntPtr hwnd,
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
        int maxNodes,
        int budgetMs,
        Stopwatch sw,
        bool hideSensitive = true)
    {
        if (sw.ElapsedMilliseconds >= budgetMs) return;
        try
        {
            var iid = IID_IAccessible;
            if (AccessibleObjectFromWindow(hwnd, unchecked((uint)NativeWin32.OBJID_CLIENT), ref iid, out var obj) != 0 ||
                obj is not IAccessible acc)
                return;

            WalkMsaaNode(
                acc, 0, windowId, windowType, pkg, layer, screenW, screenH,
                maxTextLen, filterMode, skipOutput, isFgAppWindow,
                seenBounds, keyOcc, hashParts, appHashParts, pkgHashParts,
                outNodes, ref counter, path, depth, maxNodes, budgetMs, sw, hideSensitive);
        }
        catch { }
    }

    private static void WalkMsaaNode(
        IAccessible acc,
        object childId,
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
        int maxNodes,
        int budgetMs,
        Stopwatch sw,
        bool hideSensitive = true)
    {
        if (depth > 12 || outNodes.Count >= maxNodes || sw.ElapsedMilliseconds >= budgetMs) return;

        int state = 0;
        try
        {
            var stObj = acc.get_accState(childId);
            if (stObj is int si) state = si;
        }
        catch { }

        if ((state & (STATE_SYSTEM_INVISIBLE | STATE_SYSTEM_OFFSCREEN)) != 0) return;

        int x = 0, y = 0, w = 0, h = 0;
        try { acc.accLocation(out x, out y, out w, out h, childId); }
        catch { return; }
        if (w <= 0 || h <= 0) return;
        if (x + w <= 0 || y + h <= 0 || x >= screenW || y >= screenH) return;

        string role = "Custom";
        try
        {
            var rObj = acc.get_accRole(childId);
            if (rObj is int rInt) role = MapMsaaRole((uint)rInt);
            else if (rObj is string rStr && !string.IsNullOrWhiteSpace(rStr)) role = rStr;
        }
        catch { }

        string name = "", val = "", desc = "", defAct = "";
        bool isPassword = (state & STATE_SYSTEM_PROTECTED) != 0;
        bool maskPwd = isPassword && hideSensitive;
        try { name = UiTreeParser.CleanText(acc.get_accName(childId)); } catch { }
        if (maskPwd) { val = UiTreeParser.PasswordPlaceholder; }
        else { try { val = UiTreeParser.CleanText(acc.get_accValue(childId)); } catch { } }
        try { desc = UiTreeParser.CleanText(acc.get_accDescription(childId)); } catch { }
        try { defAct = UiTreeParser.CleanText(acc.get_accDefaultAction(childId)); } catch { }

        bool isFocused = (state & STATE_SYSTEM_FOCUSED) != 0;
        bool isChecked = (state & (STATE_SYSTEM_CHECKED | STATE_SYSTEM_SELECTED)) != 0;
        bool isEnabled = (state & STATE_SYSTEM_UNAVAILABLE) == 0;
        bool editable = isEnabled && (role is "Edit" or "Document" or "ComboBox") && (state & STATE_SYSTEM_READONLY) == 0;
        bool clickable = ClickableRoles.Contains(role) || !string.IsNullOrEmpty(defAct) || (state & STATE_SYSTEM_LINKED) != 0;

        string rawText = maskPwd ? UiTreeParser.PasswordPlaceholder : (!string.IsNullOrEmpty(val) ? val : name);
        string rawDesc = (!string.IsNullOrEmpty(val) && !string.IsNullOrEmpty(name) && name != val) ? name : desc;
        string hint = (editable && string.IsNullOrEmpty(val) && !string.IsNullOrEmpty(name)) ? name : "";
        if (!maskPwd && editable && string.IsNullOrEmpty(val)) rawText = "";

        EmitNodeIfMeaningful(
            windowId, windowType, pkg, layer, role, rawText, rawDesc, hint, viewId: "",
            x, y, x + w, y + h, screenW, screenH, maxTextLen,
            filterMode, skipOutput, isFgAppWindow, clickable, editable, scrollable: false,
            moreBelow: false, moreAbove: false, isChecked, isFocused, isPassword,
            source: "msaa", ariaRole: "", defaultAction: defAct,
            seenBounds, keyOcc, hashParts, appHashParts, pkgHashParts, outNodes, ref counter, path, hideSensitive);

        if (childId is int cid && cid != 0) return;

        int childCount = 0;
        try { childCount = Math.Min(acc.accChildCount, 60); } catch { return; }
        if (childCount <= 0) return;

        var children = new object[childCount];
        try
        {
            if (AccessibleChildren(acc, 0, childCount, children, out int obtained) != 0 || obtained <= 0)
                return;
            for (int i = 0; i < obtained && outNodes.Count < maxNodes && sw.ElapsedMilliseconds < budgetMs; i++)
            {
                var c = children[i];
                if (c is IAccessible childAcc)
                {
                    WalkMsaaNode(
                        childAcc, 0, windowId, windowType, pkg, layer, screenW, screenH,
                        maxTextLen, filterMode, skipOutput, isFgAppWindow,
                        seenBounds, keyOcc, hashParts, appHashParts, pkgHashParts,
                        outNodes, ref counter, $"{path}.{i}", depth + 1, maxNodes, budgetMs, sw, hideSensitive);
                }
                else if (c is int simpleChildId && simpleChildId > 0)
                {
                    WalkMsaaNode(
                        acc, simpleChildId, windowId, windowType, pkg, layer, screenW, screenH,
                        maxTextLen, filterMode, skipOutput, isFgAppWindow,
                        seenBounds, keyOcc, hashParts, appHashParts, pkgHashParts,
                        outNodes, ref counter, $"{path}.s{simpleChildId}", depth + 1, maxNodes, budgetMs, sw, hideSensitive);
                }
            }
        }
        catch { }
    }

    // =========================================================================
    // Unified Node Emission + Live Element Lookup
    // =========================================================================

    private static void EmitNodeIfMeaningful(
        int windowId,
        string windowType,
        string pkg,
        int layer,
        string role,
        string rawText,
        string rawDesc,
        string hint,
        string viewId,
        int l,
        int t,
        int r,
        int b,
        int screenW,
        int screenH,
        int maxTextLen,
        string filterMode,
        bool skipOutput,
        bool isFgAppWindow,
        bool clickable,
        bool editable,
        bool scrollable,
        bool moreBelow,
        bool moreAbove,
        bool isChecked,
        bool isFocused,
        bool isPassword,
        string source,
        string ariaRole,
        string defaultAction,
        HashSet<string> seenBounds,
        Dictionary<string, int> keyOcc,
        StringBuilder hashParts,
        StringBuilder appHashParts,
        StringBuilder pkgHashParts,
        List<IndexedNode> outNodes,
        ref int counter,
        string path,
        bool hideSensitive = true)
    {
        bool maskPwd = isPassword && hideSensitive;
        if (maskPwd)
        {
            rawText = UiTreeParser.PasswordPlaceholder;
        }
        bool inScreen = r > 0 && b > 0 && l < screenW && t < screenH;
        bool isInteractive = clickable || editable || scrollable || isFocused;
        bool meaningful = inScreen && (!string.IsNullOrEmpty(rawText) || !string.IsNullOrEmpty(rawDesc) || !string.IsNullOrEmpty(hint) || isInteractive);
        if (!meaningful) return;

        string dedup = $"{windowId}:{l / 2},{t / 2},{r / 2},{b / 2}:{Take(rawText, 40)}:{Take(rawDesc, 40)}";
        if (!seenBounds.Add(dedup)) return;

        string hashLine = $"{windowId}:{role}:{Take(rawText, 200)}:{(maskPwd ? 0 : rawText.Length)}:{Take(rawDesc, 200)}:{l},{t},{r},{b}:{isChecked}:{isFocused}\n";
        hashParts.Append(hashLine);
        pkgHashParts.Append(hashLine);
        if (isFgAppWindow) appHashParts.Append(hashLine);

        bool passesFilter = filterMode switch
        {
            "clickable" => clickable,
            "interactive" => isInteractive,
            _ => true
        };
        if (skipOutput || !passesFilter) return;

        string baseKey = !string.IsNullOrEmpty(viewId)
            ? $"{pkg}#{viewId}"
            : $"{pkg}@{role}#{UiTreeParser.Sha8($"{role}|{Take(rawText, 60)}|{Take(rawDesc, 60)}|{path}")}";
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
            Text: maskPwd ? UiTreeParser.PasswordPlaceholder : Take(rawText, maxTextLen),
            TextLength: maskPwd ? 0 : rawText.Length,
            Desc: Take(rawDesc, maxTextLen),
            Hint: Take(hint, 200),
            ViewId: viewId,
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
            IsPassword: isPassword,
            Source: source,
            AriaRole: ariaRole,
            DefaultAction: defaultAction
        ));
    }

    private static IUIAutomationElement? FindLiveUia3Element(IndexedNode target)
    {
        if (_uia == null) return null;
        try
        {
            var atPt = _uia.ElementFromPoint(new TAGPOINT { x = target.Cx, y = target.Cy });
            if (atPt != null && MatchesUia3Node(atPt, target)) return atPt;
        }
        catch { }

        try
        {
            var foc = _uia.GetFocusedElement();
            if (foc != null && MatchesUia3Node(foc, target)) return foc;
        }
        catch { }

        // Only do a scoped FindFirst when foreground window matches target's package (never stall walking an unrelated giant window!)
        try
        {
            var fg = NativeWin32.GetForegroundWindow();
            if (fg != IntPtr.Zero &&
                string.Equals(NativeWin32.GetProcessNameForWindow(fg), target.PackageName, StringComparison.OrdinalIgnoreCase))
            {
                var root = _uia.ElementFromHandle(fg);
                if (root != null)
                {
                    if (!string.IsNullOrEmpty(target.ViewId))
                    {
                        var cond = _uia.CreatePropertyCondition(UIA_AutomationIdPropertyId, target.ViewId);
                        var found = root.FindFirst(4, cond);
                        if (found != null && MatchesUia3Node(found, target)) return found;
                    }
                    if (!string.IsNullOrEmpty(target.Text))
                    {
                        var cond = _uia.CreatePropertyCondition(UIA_NamePropertyId, target.Text);
                        var found = root.FindFirst(4, cond);
                        if (found != null && MatchesUia3Node(found, target)) return found;
                    }
                }
            }
        }
        catch { }

        return null;
    }

    private static bool MatchesUia3Node(IUIAutomationElement el, IndexedNode target)
    {
        try
        {
            var r = el.CurrentBoundingRectangle;
            bool boundsClose = Math.Abs(r.left - target.Left) <= 8 &&
                               Math.Abs(r.top - target.Top) <= 8 &&
                               Math.Abs(r.right - target.Right) <= 8 &&
                               Math.Abs(r.bottom - target.Bottom) <= 8;
            if (!boundsClose) return false;

            string liveText = ReadUia3ElementText(el, out _);
            if (string.IsNullOrEmpty(liveText) && !target.Editable)
                liveText = UiTreeParser.CleanText(el.CurrentName);

            return TreeGuard.MatchesCapturedText(liveText, target.Text, target.TextLength);
        }
        catch
        {
            return false;
        }
    }

    private static string ReadUia3ElementText(IUIAutomationElement el, out bool isPassword)
    {
        isPassword = false;
        try
        {
            isPassword = el.CurrentIsPassword != 0;
            try
            {
                var vpObj = el.GetCurrentPattern(UIA_ValuePatternId);
                if (vpObj is IUIAutomationValuePattern vp)
                    return UiTreeParser.CleanText(vp.CurrentValue);
            }
            catch { }

            try
            {
                var tpObj = el.GetCurrentPattern(UIA_TextPatternId);
                if (tpObj is IUIAutomationTextPattern tp)
                {
                    var rng = tp.DocumentRange;
                    if (rng != null) return UiTreeParser.CleanText(rng.GetText(4000));
                }
            }
            catch { }

            var legVal = GetCurrentString(el, UIA_LegacyIAccessibleValuePropertyId);
            if (!string.IsNullOrEmpty(legVal)) return UiTreeParser.CleanText(legVal);

            return UiTreeParser.CleanText(el.CurrentName);
        }
        catch
        {
            return "";
        }
    }

    // =========================================================================
    // Property & Role Mapping Helpers
    // =========================================================================

    private static string GetCachedString(IUIAutomationElement el, int propId)
    {
        try
        {
            var v = el.GetCachedPropertyValue(propId);
            return v as string ?? "";
        }
        catch { return ""; }
    }

    private static string GetCurrentString(IUIAutomationElement el, int propId)
    {
        try
        {
            var v = el.GetCurrentPropertyValue(propId);
            return v as string ?? "";
        }
        catch { return ""; }
    }

    private static bool GetCachedBool(IUIAutomationElement el, int propId)
    {
        try
        {
            var v = el.GetCachedPropertyValue(propId);
            return v is bool b && b;
        }
        catch { return false; }
    }

    private static int GetCachedInt(IUIAutomationElement el, int propId)
    {
        try
        {
            var v = el.GetCachedPropertyValue(propId);
            return v is int i ? i : 0;
        }
        catch { return 0; }
    }

    private static double GetCachedDouble(IUIAutomationElement el, int propId, double fallback)
    {
        try
        {
            var v = el.GetCachedPropertyValue(propId);
            return v is double d ? d : fallback;
        }
        catch { return fallback; }
    }

    private static string MapControlType(int ct, string ariaRole)
    {
        string mapped = ct switch
        {
            50000 => "Button",
            50001 => "Calendar",
            50002 => "CheckBox",
            50003 => "ComboBox",
            50004 => "Edit",
            50005 => "Hyperlink",
            50006 => "Image",
            50007 => "ListItem",
            50008 => "List",
            50009 => "Menu",
            50010 => "MenuBar",
            50011 => "MenuItem",
            50012 => "ProgressBar",
            50013 => "RadioButton",
            50014 => "ScrollBar",
            50015 => "Slider",
            50016 => "Spinner",
            50017 => "StatusBar",
            50018 => "Tab",
            50019 => "TabItem",
            50020 => "Text",
            50021 => "ToolBar",
            50022 => "ToolTip",
            50023 => "Tree",
            50024 => "TreeItem",
            50025 => "Custom",
            50026 => "Group",
            50027 => "Thumb",
            50028 => "DataGrid",
            50029 => "DataItem",
            50030 => "Document",
            50031 => "SplitButton",
            50032 => "Window",
            50033 => "Pane",
            50034 => "Header",
            50035 => "HeaderItem",
            50036 => "Table",
            50037 => "TitleBar",
            50038 => "Separator",
            50039 => "SemanticZoom",
            50040 => "AppBar",
            _ => "Custom"
        };
        if (mapped is "Custom" or "Group" or "Pane" && !string.IsNullOrEmpty(ariaRole))
        {
            return ariaRole.ToLowerInvariant() switch
            {
                "button" => "Button",
                "link" => "Hyperlink",
                "textbox" or "searchbox" => "Edit",
                "checkbox" or "switch" => "CheckBox",
                "radio" => "RadioButton",
                "tab" => "TabItem",
                "menuitem" or "menuitemcheckbox" or "menuitemradio" => "MenuItem",
                "listitem" or "option" => "ListItem",
                "combobox" => "ComboBox",
                "heading" => "Text",
                _ => mapped
            };
        }
        return mapped;
    }

    private static string MapMsaaRole(uint roleId)
    {
        return roleId switch
        {
            0x2B => "Button",
            0x2C => "CheckBox",
            0x2D => "RadioButton",
            0x2E => "ComboBox",
            0x2A => "Edit",
            0x1E => "Hyperlink",
            0x0C => "MenuItem",
            0x22 => "ListItem",
            0x24 => "TreeItem",
            0x25 => "TabItem",
            0x29 => "Text",
            0x0F => "Document",
            0x09 => "Window",
            0x10 => "Pane",
            0x14 => "Group",
            _ => GetMsaaRoleTextFallback(roleId)
        };
    }

    private static string GetMsaaRoleTextFallback(uint roleId)
    {
        try
        {
            var sb = new StringBuilder(64);
            if (GetRoleTextW(roleId, sb, (uint)sb.Capacity) > 0)
                return sb.ToString();
        }
        catch { }
        return "Custom";
    }

    private static string Take(string s, int n) => s.Length <= n ? s : s[..n];

    private static void RunOnMta(Action action)
    {
        if (Thread.CurrentThread.GetApartmentState() == ApartmentState.MTA)
        {
            action();
            return;
        }
        Exception? err = null;
        var t = new Thread(() =>
        {
            try { action(); } catch (Exception ex) { err = ex; }
        });
        t.SetApartmentState(ApartmentState.MTA);
        t.IsBackground = true;
        t.Start();
        t.Join(4000);
        if (err != null) throw err;
    }

    private static T RunOnMta<T>(Func<T> func, T fallback)
    {
        if (Thread.CurrentThread.GetApartmentState() == ApartmentState.MTA)
            return func();
        T result = fallback;
        Exception? err = null;
        var t = new Thread(() =>
        {
            try { result = func(); } catch (Exception ex) { err = ex; }
        });
        t.SetApartmentState(ApartmentState.MTA);
        t.IsBackground = true;
        t.Start();
        if (!t.Join(4000)) return fallback;
        if (err != null) throw err;
        return result;
    }

    // =========================================================================
    // oleacc.dll MSAA P/Invokes
    // =========================================================================
    [DllImport("oleacc.dll")]
    private static extern int AccessibleObjectFromWindow(
        IntPtr hwnd, uint dwId, ref Guid riid, [MarshalAs(UnmanagedType.Interface)] out object ppvObject);

    [DllImport("oleacc.dll")]
    private static extern int AccessibleObjectFromPoint(
        TAGPOINT ptScreen, [MarshalAs(UnmanagedType.Interface)] out IAccessible ppacc, [MarshalAs(UnmanagedType.Struct)] out object pvarChild);

    [DllImport("oleacc.dll")]
    private static extern int AccessibleChildren(
        IAccessible paccContainer, int iChildStart, int cChildren, [Out, MarshalAs(UnmanagedType.LPArray, ArraySubType = UnmanagedType.Struct)] object[] rgvarChildren, out int pcObtained);

    [DllImport("oleacc.dll", CharSet = CharSet.Unicode)]
    private static extern uint GetRoleTextW(uint lRole, StringBuilder lpszRole, uint cchRoleMax);

    // =========================================================================
    // SDK-Exact UIA3 COM Interfaces (verified verbatim from UIAutomationClient.h)
    // =========================================================================
    [StructLayout(LayoutKind.Sequential)]
    private struct TAGPOINT { public int x; public int y; }

    [StructLayout(LayoutKind.Sequential)]
    private struct TAGRECT { public int left; public int top; public int right; public int bottom; }

    [ComImport, Guid("14314595-b4bc-4055-95f2-58f2e42c9855"), InterfaceType(ComInterfaceType.InterfaceIsIUnknown)]
    private interface IUIAutomationElementArray
    {
        int Length { get; }
        IUIAutomationElement? GetElement(int index);
    }

    [ComImport, Guid("30cbe57d-d9d0-452a-ab13-7ac5ac4825ee"), InterfaceType(ComInterfaceType.InterfaceIsIUnknown)]
    private interface IUIAutomation
    {
        int CompareElements(IUIAutomationElement el1, IUIAutomationElement el2);
        int CompareRuntimeIds(IntPtr runtimeId1, IntPtr runtimeId2);
        IUIAutomationElement GetRootElement();
        IUIAutomationElement ElementFromHandle(IntPtr hwnd);
        IUIAutomationElement ElementFromPoint(TAGPOINT pt);
        IUIAutomationElement GetFocusedElement();
        IUIAutomationElement GetRootElementBuildCache(IUIAutomationCacheRequest cacheRequest);
        IUIAutomationElement ElementFromHandleBuildCache(IntPtr hwnd, IUIAutomationCacheRequest cacheRequest);
        IUIAutomationElement ElementFromPointBuildCache(TAGPOINT pt, IUIAutomationCacheRequest cacheRequest);
        IUIAutomationElement GetFocusedElementBuildCache(IUIAutomationCacheRequest cacheRequest);
        IUIAutomationTreeWalker CreateTreeWalker(IUIAutomationCondition pCondition);
        IUIAutomationTreeWalker ControlViewWalker { get; }
        IUIAutomationTreeWalker ContentViewWalker { get; }
        IUIAutomationTreeWalker RawViewWalker { get; }
        IUIAutomationCondition RawViewCondition { get; }
        IUIAutomationCondition ControlViewCondition { get; }
        IUIAutomationCondition ContentViewCondition { get; }
        IUIAutomationCacheRequest CreateCacheRequest();
        IUIAutomationCondition CreateTrueCondition();
        IUIAutomationCondition CreateFalseCondition();
        IUIAutomationCondition CreatePropertyCondition(int propertyId, [MarshalAs(UnmanagedType.Struct)] object value);
    }

    [ComImport, Guid("d22108aa-8ac5-49a5-837b-37bbb3d7591e"), InterfaceType(ComInterfaceType.InterfaceIsIUnknown)]
    private interface IUIAutomationElement
    {
        void SetFocus();
        IntPtr GetRuntimeId();
        IUIAutomationElement? FindFirst(int scope, IUIAutomationCondition condition);
        IUIAutomationElementArray? FindAll(int scope, IUIAutomationCondition condition);
        IUIAutomationElement? FindFirstBuildCache(int scope, IUIAutomationCondition condition, IUIAutomationCacheRequest cacheRequest);
        IUIAutomationElementArray? FindAllBuildCache(int scope, IUIAutomationCondition condition, IUIAutomationCacheRequest cacheRequest);
        IUIAutomationElement BuildUpdatedCache(IUIAutomationCacheRequest cacheRequest);
        [return: MarshalAs(UnmanagedType.Struct)] object? GetCurrentPropertyValue(int propertyId);
        [return: MarshalAs(UnmanagedType.Struct)] object? GetCurrentPropertyValueEx(int propertyId, int ignoreDefaultValue);
        [return: MarshalAs(UnmanagedType.Struct)] object? GetCachedPropertyValue(int propertyId);
        [return: MarshalAs(UnmanagedType.Struct)] object? GetCachedPropertyValueEx(int propertyId, int ignoreDefaultValue);
        IntPtr GetCurrentPatternAs(int patternId, ref Guid riid);
        IntPtr GetCachedPatternAs(int patternId, ref Guid riid);
        [return: MarshalAs(UnmanagedType.IUnknown)] object? GetCurrentPattern(int patternId);
        [return: MarshalAs(UnmanagedType.IUnknown)] object? GetCachedPattern(int patternId);
        IUIAutomationElement? GetCachedParent();
        IUIAutomationElementArray? GetCachedChildren();
        int CurrentProcessId { get; }
        int CurrentControlType { get; }
        string CurrentLocalizedControlType { [return: MarshalAs(UnmanagedType.BStr)] get; }
        string CurrentName { [return: MarshalAs(UnmanagedType.BStr)] get; }
        string CurrentAcceleratorKey { [return: MarshalAs(UnmanagedType.BStr)] get; }
        string CurrentAccessKey { [return: MarshalAs(UnmanagedType.BStr)] get; }
        int CurrentHasKeyboardFocus { get; }
        int CurrentIsKeyboardFocusable { get; }
        int CurrentIsEnabled { get; }
        string CurrentAutomationId { [return: MarshalAs(UnmanagedType.BStr)] get; }
        string CurrentClassName { [return: MarshalAs(UnmanagedType.BStr)] get; }
        string CurrentHelpText { [return: MarshalAs(UnmanagedType.BStr)] get; }
        int CurrentCulture { get; }
        int CurrentIsControlElement { get; }
        int CurrentIsContentElement { get; }
        int CurrentIsPassword { get; }
        IntPtr CurrentNativeWindowHandle { get; }
        string CurrentItemType { [return: MarshalAs(UnmanagedType.BStr)] get; }
        int CurrentIsOffscreen { get; }
        int CurrentOrientation { get; }
        string CurrentFrameworkId { [return: MarshalAs(UnmanagedType.BStr)] get; }
        int CurrentIsRequiredForForm { get; }
        string CurrentItemStatus { [return: MarshalAs(UnmanagedType.BStr)] get; }
        TAGRECT CurrentBoundingRectangle { get; }
        IUIAutomationElement? CurrentLabeledBy { get; }
        string CurrentAriaRole { [return: MarshalAs(UnmanagedType.BStr)] get; }
        string CurrentAriaProperties { [return: MarshalAs(UnmanagedType.BStr)] get; }
        int CurrentIsDataValidForForm { get; }
        IntPtr CurrentControllerFor { get; }
        IntPtr CurrentDescribedBy { get; }
        IntPtr CurrentFlowsTo { get; }
        string CurrentProviderDescription { [return: MarshalAs(UnmanagedType.BStr)] get; }
        int CachedProcessId { get; }
        int CachedControlType { get; }
        string CachedLocalizedControlType { [return: MarshalAs(UnmanagedType.BStr)] get; }
        string CachedName { [return: MarshalAs(UnmanagedType.BStr)] get; }
        string CachedAcceleratorKey { [return: MarshalAs(UnmanagedType.BStr)] get; }
        string CachedAccessKey { [return: MarshalAs(UnmanagedType.BStr)] get; }
        int CachedHasKeyboardFocus { get; }
        int CachedIsKeyboardFocusable { get; }
        int CachedIsEnabled { get; }
        string CachedAutomationId { [return: MarshalAs(UnmanagedType.BStr)] get; }
        string CachedClassName { [return: MarshalAs(UnmanagedType.BStr)] get; }
        string CachedHelpText { [return: MarshalAs(UnmanagedType.BStr)] get; }
        int CachedCulture { get; }
        int CachedIsControlElement { get; }
        int CachedIsContentElement { get; }
        int CachedIsPassword { get; }
        IntPtr CachedNativeWindowHandle { get; }
        string CachedItemType { [return: MarshalAs(UnmanagedType.BStr)] get; }
        int CachedIsOffscreen { get; }
        int CachedOrientation { get; }
        string CachedFrameworkId { [return: MarshalAs(UnmanagedType.BStr)] get; }
        int CachedIsRequiredForForm { get; }
        string CachedItemStatus { [return: MarshalAs(UnmanagedType.BStr)] get; }
        TAGRECT CachedBoundingRectangle { get; }
        IUIAutomationElement? CachedLabeledBy { get; }
        string CachedAriaRole { [return: MarshalAs(UnmanagedType.BStr)] get; }
        string CachedAriaProperties { [return: MarshalAs(UnmanagedType.BStr)] get; }
        int CachedIsDataValidForForm { get; }
        IntPtr CachedControllerFor { get; }
        IntPtr CachedDescribedBy { get; }
        IntPtr CachedFlowsTo { get; }
        string CachedProviderDescription { [return: MarshalAs(UnmanagedType.BStr)] get; }
        int GetClickablePoint(out TAGPOINT clickable);
    }

    [ComImport, Guid("4042c624-389c-4afc-a630-9df854a541fc"), InterfaceType(ComInterfaceType.InterfaceIsIUnknown)]
    private interface IUIAutomationTreeWalker
    {
        IUIAutomationElement? GetParentElement(IUIAutomationElement element);
        IUIAutomationElement? GetFirstChildElement(IUIAutomationElement element);
        IUIAutomationElement? GetLastChildElement(IUIAutomationElement element);
        IUIAutomationElement? GetNextSiblingElement(IUIAutomationElement element);
        IUIAutomationElement? GetPreviousSiblingElement(IUIAutomationElement element);
        IUIAutomationElement? NormalizeElement(IUIAutomationElement element);
        IUIAutomationElement? GetParentElementBuildCache(IUIAutomationElement element, IUIAutomationCacheRequest cacheRequest);
        IUIAutomationElement? GetFirstChildElementBuildCache(IUIAutomationElement element, IUIAutomationCacheRequest cacheRequest);
        IUIAutomationElement? GetLastChildElementBuildCache(IUIAutomationElement element, IUIAutomationCacheRequest cacheRequest);
        IUIAutomationElement? GetNextSiblingElementBuildCache(IUIAutomationElement element, IUIAutomationCacheRequest cacheRequest);
        IUIAutomationElement? GetPreviousSiblingElementBuildCache(IUIAutomationElement element, IUIAutomationCacheRequest cacheRequest);
        IUIAutomationElement? NormalizeElementBuildCache(IUIAutomationElement element, IUIAutomationCacheRequest cacheRequest);
        IUIAutomationCondition Condition { get; }
    }

    [ComImport, Guid("b32a92b5-bc25-4078-9c08-d7ee95c48e03"), InterfaceType(ComInterfaceType.InterfaceIsIUnknown)]
    private interface IUIAutomationCacheRequest
    {
        void AddProperty(int propertyId);
        void AddPattern(int patternId);
        IUIAutomationCacheRequest Clone();
        int TreeScope { get; set; }
        IUIAutomationCondition TreeFilter { get; set; }
        int AutomationElementMode { get; set; }
    }

    [ComImport, Guid("352ffba8-0973-437c-a61f-f64cafd81df9"), InterfaceType(ComInterfaceType.InterfaceIsIUnknown)]
    private interface IUIAutomationCondition { }

    [ComImport, Guid("fb377fbe-8ea6-46d5-9c73-6499642d3059"), InterfaceType(ComInterfaceType.InterfaceIsIUnknown)]
    private interface IUIAutomationInvokePattern { void Invoke(); }

    [ComImport, Guid("94cf8058-9b8d-4ab9-8bfd-4cd0a33c8c70"), InterfaceType(ComInterfaceType.InterfaceIsIUnknown)]
    private interface IUIAutomationTogglePattern
    {
        void Toggle();
        int CurrentToggleState { get; }
        int CachedToggleState { get; }
    }

    [ComImport, Guid("a8efa66a-0fda-421a-9194-38021f3578ea"), InterfaceType(ComInterfaceType.InterfaceIsIUnknown)]
    private interface IUIAutomationSelectionItemPattern { void Select(); }

    [ComImport, Guid("619be086-1f4e-4ee4-bafa-210128738730"), InterfaceType(ComInterfaceType.InterfaceIsIUnknown)]
    private interface IUIAutomationExpandCollapsePattern
    {
        void Expand();
        void Collapse();
        int CurrentExpandCollapseState { get; }
    }

    [ComImport, Guid("a94cd8b1-0844-4cd6-9d2d-640537ab39e9"), InterfaceType(ComInterfaceType.InterfaceIsIUnknown)]
    private interface IUIAutomationValuePattern
    {
        void SetValue([MarshalAs(UnmanagedType.BStr)] string val);
        string CurrentValue { [return: MarshalAs(UnmanagedType.BStr)] get; }
        int CurrentIsReadOnly { get; }
    }

    [ComImport, Guid("32eba289-3583-42c9-9c59-3b6d9a1e9b6a"), InterfaceType(ComInterfaceType.InterfaceIsIUnknown)]
    private interface IUIAutomationTextPattern
    {
        IUIAutomationTextRange RangeFromPoint(TAGPOINT pt);
        IUIAutomationTextRange RangeFromChild(IUIAutomationElement child);
        IntPtr GetSelection();
        IntPtr GetVisibleRanges();
        IUIAutomationTextRange? DocumentRange { get; }
    }

    [ComImport, Guid("a543cc6a-f4ae-494b-8239-c814481187a8"), InterfaceType(ComInterfaceType.InterfaceIsIUnknown)]
    private interface IUIAutomationTextRange
    {
        IUIAutomationTextRange Clone();
        int Compare(IUIAutomationTextRange range);
        int CompareEndpoints(int srcEndPoint, IUIAutomationTextRange range, int targetEndPoint);
        void ExpandToEnclosingUnit(int textUnit);
        IUIAutomationTextRange? FindAttribute(int attr, [MarshalAs(UnmanagedType.Struct)] object val, int backward);
        IUIAutomationTextRange? FindText([MarshalAs(UnmanagedType.BStr)] string text, int backward, int ignoreCase);
        [return: MarshalAs(UnmanagedType.Struct)] object? GetAttributeValue(int attr);
        IntPtr GetBoundingRectangles();
        IUIAutomationElement? GetEnclosingElement();
        [return: MarshalAs(UnmanagedType.BStr)] string GetText(int maxLength);
    }

    [ComImport, Guid("828055ad-355b-4435-86d5-3b51c14a9b1b"), InterfaceType(ComInterfaceType.InterfaceIsIUnknown)]
    private interface IUIAutomationLegacyIAccessiblePattern
    {
        void Select(int flagsSelect);
        void DoDefaultAction();
        void SetValue([MarshalAs(UnmanagedType.LPWStr)] string szValue);
    }
}
