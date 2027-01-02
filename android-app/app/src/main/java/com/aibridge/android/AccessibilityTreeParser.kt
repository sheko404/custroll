package com.aibridge.android

import android.graphics.Rect
import android.view.accessibility.AccessibilityNodeInfo
import android.view.accessibility.AccessibilityWindowInfo
import org.json.JSONArray
import org.json.JSONObject
import java.security.MessageDigest

data class WindowSummary(
    val windowId: Int,
    val type: String,
    val packageName: String,
    val title: String,
    val layer: Int,
    val active: Boolean,
    val focused: Boolean,
    val bounds: Rect
) {
    fun toJson(): JSONObject = JSONObject().apply {
        put("window_id", windowId)
        put("type", type)
        put("package", packageName)
        if (title.isNotEmpty()) put("title", title)
        put("layer", layer)
        put("active", active)
        put("focused", focused)
        put("bounds", JSONArray().apply {
            put(bounds.left); put(bounds.top); put(bounds.right); put(bounds.bottom)
        })
    }
}

data class IndexedNode(
    val id: Int,
    val key: String,
    val windowId: Int,
    val windowType: String,
    val packageName: String,
    val layer: Int,
    val role: String,
    val text: String,
    val textLength: Int,
    val desc: String,
    val hint: String,
    val viewId: String,
    val bounds: Rect,
    val cx: Int,
    val cy: Int,
    val clickable: Boolean,
    val editable: Boolean,
    val scrollable: Boolean,
    val moreBelow: Boolean,
    val moreAbove: Boolean,
    val itemCount: Int,
    val checked: Boolean,
    val focused: Boolean,
    val isPassword: Boolean = false
) {
    fun toJson(hideSensitive: Boolean = BridgeConfig.hideSensitiveEnabled): JSONObject = JSONObject().apply {
        val redactPwd = isPassword && hideSensitive
        put("id", id)
        put("key", key)
        put("window_id", windowId)
        put("window_type", windowType)
        put("package", packageName)
        put("layer", layer)
        put("role", role)
        put("text", if (redactPwd) AccessibilityTreeParser.PASSWORD_PLACEHOLDER else text)
        put("text_length", if (redactPwd) 0 else textLength)
        put("desc", desc)
        if (isPassword) put("is_password", true)
        if (hint.isNotEmpty()) put("hint", hint)
        if (viewId.isNotEmpty()) put("view_id", viewId)
        put("bounds", JSONArray().apply {
            put(bounds.left); put(bounds.top); put(bounds.right); put(bounds.bottom)
        })
        put("cx", cx)
        put("cy", cy)
        put("clickable", clickable)
        put("editable", editable)
        put("scrollable", scrollable)
        if (scrollable) {
            put("more_below", moreBelow)
            put("more_above", moreAbove)
            if (itemCount >= 0) put("item_count", itemCount)
        }
        put("checked", checked)
        put("focused", focused)
    }
}

data class ScreenSnapshot(
    val foregroundPackage: String,
    val windows: List<WindowSummary>,
    val nodes: List<IndexedNode>,
    val focusedNode: IndexedNode?,
    val imeUp: Boolean,
    val screenHash: String,
    val appHash: String,
    val windowHashes: Map<String, String>,
    val sensitivePaused: Boolean = false,
    val sensitiveReason: String = ""
)

object AccessibilityTreeParser {

    const val PASSWORD_PLACEHOLDER = "[PASSWORD_REDACTED]"

    private val SENSITIVE_PACKAGE_SUBSTRINGS = listOf(
        "bitwarden", "onepassword", "agilebits", "lastpass", "dashlane",
        "keepass", "enpass", "nordpass", "proton.android.pass", "roboform",
        "keepersecurity", "zoho.vault", "authenticator", "authy", "andotp",
        "beemdevelopment.aegis", "duomobile", "okta.android.auth",
        "credentialmanager", "android.keychain", "samsungpass", "samsung.android.authfw",
        "biometricprompt"
    )

    private val SENSITIVE_TITLE_KEYWORDS = listOf(
        "confirm your pin", "confirm your pattern", "confirm your password",
        "verify it's you", "verify your identity", "biometric", "fingerprint",
        "use passkey", "unlock vault", "master password", "credential"
    )

    fun isSensitiveForeground(pkg: String, title: String = ""): Boolean {
        val p = pkg.trim().lowercase()
        val t = title.trim().lowercase()
        if (p.isNotEmpty() && SENSITIVE_PACKAGE_SUBSTRINGS.any { p.contains(it) }) {
            return true
        }
        if (t.isNotEmpty() && SENSITIVE_TITLE_KEYWORDS.any { t.contains(it) }) {
            return true
        }
        return false
    }

    // Strip invisible bidi / zero-width control marks (U+200B..U+200F, U+202A..U+202E, U+2066..U+2069, U+FEFF)
    private val BIDI_REGEX = Regex("[\\u200B-\\u200F\\u202A-\\u202E\\u2066-\\u2069\\uFEFF]+")

    // Persistent system chrome packages excluded when filter=app (while keeping real system dialogs!)
    private val CHROME_ONLY_TITLES = setOf(
        "navigation bar", "status bar", "edge panel", "smart sidebar", "one hand operation"
    )

    fun cleanText(raw: CharSequence?): String {
        if (raw == null) return ""
        return BIDI_REGEX.replace(raw.toString(), "").trim()
    }

    /**
     * Reads the real user-entered text of a node, never mistaking placeholder/hint text for entered value.
     * Returns Pair(actualText, isShowingHint).
     */
    fun readRealText(node: AccessibilityNodeInfo): Pair<String, Boolean> {
        val raw = cleanText(node.text)
        val hint = cleanText(node.hintText)
        val showingHint = node.isShowingHintText || (raw.isNotEmpty() && hint.isNotEmpty() && raw == hint && node.isEditable)
        return if (showingHint) Pair("", true) else Pair(raw, false)
    }

    fun windowTypeName(type: Int): String = when (type) {
        AccessibilityWindowInfo.TYPE_APPLICATION -> "application"
        AccessibilityWindowInfo.TYPE_INPUT_METHOD -> "input_method"
        AccessibilityWindowInfo.TYPE_SYSTEM -> "system"
        AccessibilityWindowInfo.TYPE_ACCESSIBILITY_OVERLAY -> "overlay"
        AccessibilityWindowInfo.TYPE_SPLIT_SCREEN_DIVIDER -> "split_divider"
        else -> "other($type)"
    }

    private fun isPersistentChrome(pkg: String, wType: String, title: String, wRect: Rect, screenH: Int): Boolean {
        val tLower = title.lowercase()
        if (CHROME_ONLY_TITLES.any { tLower.contains(it) }) return true
        if (pkg == "com.android.systemui" && wType == "system") {
            // Status bar (top strip) or nav bar (bottom strip) — keep full-screen shade/dialogs!
            if (wRect.height() < (screenH * 0.14f).toInt()) return true
        }
        if (pkg.contains("edge") || pkg.contains("sidebar") || pkg.contains("smartsidebar")) return true
        return false
    }

    fun parseAllWindows(
        windows: List<AccessibilityWindowInfo>?,
        fallbackRoot: AccessibilityNodeInfo?,
        screenW: Int,
        screenH: Int,
        full: Boolean = false,
        filter: String = "",
        excludePackages: Set<String> = emptySet(),
        hideSensitive: Boolean = BridgeConfig.hideSensitiveEnabled
    ): ScreenSnapshot {
        val summaries = mutableListOf<WindowSummary>()
        val outNodes = mutableListOf<IndexedNode>()
        val hashParts = StringBuilder(2048)
        val appHashParts = StringBuilder(2048)
        val perPkgHashParts = mutableMapOf<String, StringBuilder>()
        val counter = intArrayOf(0)
        val seenBoundsKeys = HashSet<String>()
        val keyOccurrences = HashMap<String, Int>()
        val maxTextLen = if (full) 32000 else 4000
        val filterMode = filter.trim().lowercase()
        var focusedNode: IndexedNode? = null
        var imeUp = false

        val sortedWindows = (windows ?: emptyList()).sortedByDescending { it.layer }

        // First pass to determine foreground package & title
        var detectedFgPkg = "unknown"
        var detectedFgTitle = ""
        for (win in sortedWindows) {
            val wType = windowTypeName(win.type)
            if (wType == "input_method") {
                val r = Rect()
                win.getBoundsInScreen(r)
                if (r.width() > 0 && r.height() > 0) imeUp = true
            }
            if (detectedFgPkg == "unknown" && win.isActive && wType != "input_method") {
                val root = try { win.root } catch (_: Exception) { null }
                if (root != null) {
                    detectedFgPkg = root.packageName?.toString() ?: "unknown"
                    detectedFgTitle = cleanText(win.title)
                    root.recycle()
                }
            }
        }
        if (detectedFgPkg == "unknown" && fallbackRoot != null) {
            detectedFgPkg = fallbackRoot.packageName?.toString() ?: "unknown"
        }

        // Pause tree reads while a password manager or system credential prompt is in front (when hideSensitive is on)
        if (hideSensitive && isSensitiveForeground(detectedFgPkg, detectedFgTitle)) {
            val reason = "Tree reads paused while password manager or credential prompt ($detectedFgPkg) is in front."
            return ScreenSnapshot(
                foregroundPackage = detectedFgPkg,
                windows = emptyList(),
                nodes = emptyList(),
                focusedNode = null,
                imeUp = imeUp,
                screenHash = sha16("SENSITIVE_PAUSED|$detectedFgPkg"),
                appHash = sha16("SENSITIVE_PAUSED|$detectedFgPkg"),
                windowHashes = emptyMap(),
                sensitivePaused = true,
                sensitiveReason = reason
            )
        }

        if (sortedWindows.isNotEmpty()) {
            for (win in sortedWindows) {
                val root = try {
                    win.root
                } catch (_: Exception) {
                    null
                } ?: continue

                try {
                    val pkg = root.packageName?.toString() ?: "unknown"
                    val wType = windowTypeName(win.type)
                    val title = cleanText(win.title)
                    val wRect = Rect()
                    win.getBoundsInScreen(wRect)
                    val summary = WindowSummary(
                        windowId = win.id,
                        type = wType,
                        packageName = pkg,
                        title = title,
                        layer = win.layer,
                        active = win.isActive,
                        focused = win.isFocused,
                        bounds = wRect
                    )
                    val skipWindowForOutput =
                        excludePackages.contains(pkg) ||
                        (filterMode == "app" && (wType == "input_method" || isPersistentChrome(pkg, wType, title, wRect, screenH)))

                    // 3.7: Filter WindowStack summaries with the same filter=app / exclude_packages rules
                    if (!skipWindowForOutput) {
                        summaries.add(summary)
                    }

                    val isFgAppWindow = (wType == "application" && (pkg == detectedFgPkg || detectedFgPkg == "unknown"))
                    val pkgSb = perPkgHashParts.getOrPut(pkg) { StringBuilder(512) }

                    walk(
                        node = root,
                        windowId = win.id,
                        windowType = wType,
                        pkg = pkg,
                        layer = win.layer,
                        screenW = screenW,
                        screenH = screenH,
                        maxTextLen = maxTextLen,
                        filterMode = filterMode,
                        skipOutput = skipWindowForOutput,
                        isFgAppWindow = isFgAppWindow,
                        seenBoundsKeys = seenBoundsKeys,
                        keyOccurrences = keyOccurrences,
                        hashParts = hashParts,
                        appHashParts = appHashParts,
                        pkgHashParts = pkgSb,
                        out = outNodes,
                        counter = counter,
                        path = "0",
                        depth = 0,
                        hideSensitive = hideSensitive
                    )
                } finally {
                    root.recycle()
                }
            }
        } else if (fallbackRoot != null) {
            val pkg = fallbackRoot.packageName?.toString() ?: "unknown"
            detectedFgPkg = pkg
            summaries.add(
                WindowSummary(
                    windowId = fallbackRoot.windowId,
                    type = "application",
                    packageName = pkg,
                    title = "",
                    layer = 0,
                    active = true,
                    focused = true,
                    bounds = Rect(0, 0, screenW, screenH)
                )
            )
            val pkgSb = perPkgHashParts.getOrPut(pkg) { StringBuilder(512) }
            walk(
                node = fallbackRoot,
                windowId = fallbackRoot.windowId,
                windowType = "application",
                pkg = pkg,
                layer = 0,
                screenW = screenW,
                screenH = screenH,
                maxTextLen = maxTextLen,
                filterMode = filterMode,
                skipOutput = excludePackages.contains(pkg),
                isFgAppWindow = true,
                seenBoundsKeys = seenBoundsKeys,
                keyOccurrences = keyOccurrences,
                hashParts = hashParts,
                appHashParts = appHashParts,
                pkgHashParts = pkgSb,
                out = outNodes,
                counter = counter,
                path = "0",
                depth = 0,
                hideSensitive = hideSensitive
            )
        }

        for (n in outNodes) {
            if (n.focused) {
                focusedNode = n
                break
            }
        }

        val fgPkg = summaries.firstOrNull { it.active && it.type != "input_method" }?.packageName
            ?: summaries.firstOrNull { it.type != "input_method" && it.packageName != "com.android.systemui" }?.packageName
            ?: summaries.firstOrNull()?.packageName
            ?: detectedFgPkg

        val screenHash = sha16(fgPkg + "|" + summaries.joinToString(";") { "${it.windowId}:${it.packageName}:${it.type}" } + "|" + hashParts.toString())
        val appHash = sha16(fgPkg + "|" + appHashParts.toString())
        val winHashes = perPkgHashParts.mapValues { (k, v) -> sha16(k + "|" + v.toString()) }

        return ScreenSnapshot(
            foregroundPackage = fgPkg,
            windows = summaries,
            nodes = outNodes,
            focusedNode = focusedNode,
            imeUp = imeUp,
            screenHash = screenHash,
            appHash = appHash,
            windowHashes = winHashes
        )
    }

    private fun walk(
        node: AccessibilityNodeInfo,
        windowId: Int,
        windowType: String,
        pkg: String,
        layer: Int,
        screenW: Int,
        screenH: Int,
        maxTextLen: Int,
        filterMode: String,
        skipOutput: Boolean,
        isFgAppWindow: Boolean,
        seenBoundsKeys: HashSet<String>,
        keyOccurrences: HashMap<String, Int>,
        hashParts: StringBuilder,
        appHashParts: StringBuilder,
        pkgHashParts: StringBuilder,
        out: MutableList<IndexedNode>,
        counter: IntArray,
        path: String,
        depth: Int,
        hideSensitive: Boolean = true
    ) {
        if (depth > 45 || out.size >= 400) return
        if (!node.isVisibleToUser) return

        val rect = Rect()
        node.getBoundsInScreen(rect)
        val inScreen = rect.width() > 0 && rect.height() > 0 &&
            rect.right > 0 && rect.bottom > 0 &&
            rect.left < screenW && rect.top < screenH

        val isPwd = node.isPassword
        val maskPwd = isPwd && hideSensitive
        val rawText = if (maskPwd) PASSWORD_PLACEHOLDER else readRealText(node).first
        val rawDesc = cleanText(node.contentDescription)
        val hint = cleanText(node.hintText)
        val viewId = node.viewIdResourceName?.substringAfterLast("/") ?: ""
        val cls = node.className?.toString()?.substringAfterLast(".") ?: "View"

        val isInteractive = node.isClickable || node.isEditable || node.isScrollable || node.isCheckable || node.isFocused
        val meaningful = inScreen && (
            rawText.isNotEmpty() ||
                rawDesc.isNotEmpty() ||
                hint.isNotEmpty() ||
                isInteractive
            )

        val passesFilter = when (filterMode) {
            "clickable" -> node.isClickable
            "interactive" -> isInteractive
            else -> true
        }

        if (meaningful) {
            val dedupKey = if (pkg == "com.android.systemui" && !node.isClickable && rect.top < 140) {
                "$windowId:${rect.left},${rect.top},${rect.right},${rect.bottom}"
            } else {
                "$windowId:$cls:${rect.left},${rect.top},${rect.right},${rect.bottom}:${rawText.take(40)}:${rawDesc.take(40)}"
            }
            if (seenBoundsKeys.add(dedupKey)) {
                val entryHashLine = "$windowId:$cls:${rawText.take(200)}:${rawText.length}:${rawDesc.take(200)}:${rect.left},${rect.top},${rect.right},${rect.bottom}:${node.isChecked}:${node.isFocused}\n"
                hashParts.append(entryHashLine)
                pkgHashParts.append(entryHashLine)
                if (isFgAppWindow) appHashParts.append(entryHashLine)

                if (!skipOutput && passesFilter) {
                    val baseKey = if (viewId.isNotEmpty()) {
                        "$pkg#$viewId"
                    } else {
                        val sig = sha8("$cls|${rawText.take(60)}|${rawDesc.take(60)}|$path")
                        "$pkg@$cls#$sig"
                    }
                    val occ = keyOccurrences.getOrDefault(baseKey, 0)
                    keyOccurrences[baseKey] = occ + 1
                    val stableKey = if (occ == 0) baseKey else "$baseKey[$occ]"

                    var moreBelow = false
                    var moreAbove = false
                    var itemCount = -1
                    if (node.isScrollable) {
                        val actions = node.actionList
                        for (a in actions) {
                            if (a.id == AccessibilityNodeInfo.ACTION_SCROLL_FORWARD) moreBelow = true
                            if (a.id == AccessibilityNodeInfo.ACTION_SCROLL_BACKWARD) moreAbove = true
                        }
                        val col = node.collectionInfo
                        if (col != null) {
                            itemCount = col.rowCount.coerceAtLeast(col.columnCount)
                        }
                    }

                    counter[0] += 1
                    val cx = ((rect.left.coerceAtLeast(0) + rect.right.coerceAtMost(screenW)) / 2)
                    val cy = ((rect.top.coerceAtLeast(0) + rect.bottom.coerceAtMost(screenH)) / 2)
                    out.add(
                        IndexedNode(
                            id = counter[0],
                            key = stableKey,
                            windowId = windowId,
                            windowType = windowType,
                            packageName = pkg,
                            layer = layer,
                            role = cls,
                            text = if (maskPwd) PASSWORD_PLACEHOLDER else rawText.take(maxTextLen),
                            textLength = if (maskPwd) 0 else rawText.length,
                            desc = rawDesc.take(maxTextLen),
                            hint = hint.take(200),
                            viewId = viewId,
                            bounds = Rect(rect),
                            cx = cx,
                            cy = cy,
                            clickable = node.isClickable,
                            editable = node.isEditable,
                            scrollable = node.isScrollable,
                            moreBelow = moreBelow,
                            moreAbove = moreAbove,
                            itemCount = itemCount,
                            checked = node.isChecked,
                            focused = node.isFocused,
                            isPassword = isPwd
                        )
                    )
                }
            }
        }

        val childCount = node.childCount
        for (i in 0 until childCount) {
            val child = node.getChild(i) ?: continue
            try {
                walk(
                    child, windowId, windowType, pkg, layer, screenW, screenH,
                    maxTextLen, filterMode, skipOutput, isFgAppWindow, seenBoundsKeys,
                    keyOccurrences, hashParts, appHashParts, pkgHashParts, out, counter,
                    "$path.$i", depth + 1, hideSensitive
                )
            } finally {
                child.recycle()
            }
        }
    }

    private fun sha16(s: String): String {
        val digest = MessageDigest.getInstance("SHA-256").digest(s.toByteArray(Charsets.UTF_8))
        return digest.take(8).joinToString("") { "%02x".format(it) }
    }

    private fun sha8(s: String): String {
        val digest = MessageDigest.getInstance("SHA-256").digest(s.toByteArray(Charsets.UTF_8))
        return digest.take(4).joinToString("") { "%02x".format(it) }
    }

    fun findMatchingNodeAcrossWindows(
        windows: List<AccessibilityWindowInfo>?,
        fallbackRoot: AccessibilityNodeInfo?,
        target: IndexedNode,
        explicitWindowId: Int? = null
    ): AccessibilityNodeInfo? {
        val preferredWinId = explicitWindowId ?: target.windowId
        val winList = windows ?: emptyList()

        for (win in winList) {
            if (win.id == preferredWinId) {
                val root = try { win.root } catch (_: Exception) { null } ?: continue
                try {
                    val found = findRecursive(root, target, depth = 0)
                    if (found != null) return found
                } finally {
                    root.recycle()
                }
            }
        }

        for (win in winList.sortedByDescending { it.layer }) {
            if (win.id == preferredWinId) continue
            val root = try { win.root } catch (_: Exception) { null } ?: continue
            try {
                val found = findRecursive(root, target, depth = 0)
                if (found != null) return found
            } finally {
                root.recycle()
            }
        }

        if (fallbackRoot != null) {
            return findRecursive(fallbackRoot, target, depth = 0)
        }
        return null
    }

    fun getForegroundPackage(
        windows: List<AccessibilityWindowInfo>?,
        fallbackRoot: AccessibilityNodeInfo?
    ): String {
        val sorted = (windows ?: emptyList()).sortedByDescending { it.layer }
        for (win in sorted) {
            val wType = windowTypeName(win.type)
            if (win.isActive && wType != "input_method") {
                val root = try { win.root } catch (_: Exception) { null }
                if (root != null) {
                    val pkg = root.packageName?.toString() ?: "unknown"
                    root.recycle()
                    if (pkg != "unknown") return pkg
                }
            }
        }
        for (win in sorted) {
            val wType = windowTypeName(win.type)
            if (wType != "input_method") {
                val root = try { win.root } catch (_: Exception) { null }
                if (root != null) {
                    val pkg = root.packageName?.toString() ?: "unknown"
                    root.recycle()
                    if (pkg != "unknown" && pkg != "com.android.systemui") return pkg
                }
            }
        }
        return fallbackRoot?.packageName?.toString() ?: "unknown"
    }

    private fun findRecursive(
        node: AccessibilityNodeInfo,
        target: IndexedNode,
        depth: Int
    ): AccessibilityNodeInfo? {
        if (depth > 45) return null
        val rect = Rect()
        node.getBoundsInScreen(rect)
        val (text, _) = readRealText(node)
        val desc = cleanText(node.contentDescription)
        val cls = node.className?.toString()?.substringAfterLast(".") ?: "View"

        val textMatch = TreeGuard.matchesCapturedText(text, target.text, target.textLength)
        val descMatch = if (target.desc.length >= 4000) desc.startsWith(target.desc) else desc == target.desc

        if (rect == target.bounds && cls == target.role && textMatch && descMatch) {
            return AccessibilityNodeInfo.obtain(node)
        }

        for (i in 0 until node.childCount) {
            val child = node.getChild(i) ?: continue
            val found = findRecursive(child, target, depth + 1)
            child.recycle()
            if (found != null) return found
        }
        return null
    }

    fun findFocusedInputAcrossWindows(
        windows: List<AccessibilityWindowInfo>?,
        fallbackRoot: AccessibilityNodeInfo?
    ): AccessibilityNodeInfo? {
        val winList = (windows ?: emptyList()).sortedByDescending { it.layer }
        for (win in winList) {
            val root = try { win.root } catch (_: Exception) { null } ?: continue
            try {
                val focused = root.findFocus(AccessibilityNodeInfo.FOCUS_INPUT)
                if (focused != null) return focused
            } finally {
                root.recycle()
            }
        }
        return fallbackRoot?.findFocus(AccessibilityNodeInfo.FOCUS_INPUT)
    }
}
