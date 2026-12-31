package com.aibridge.android

/**
 * Pure-Kotlin validation and matching helpers shared by BridgeAccessibilityService
 * and AccessibilityTreeParser, designed so every critical invariant can be
 * exhaustively unit-tested on the JVM via Gradle testDebugUnitTest.
 */
object TreeGuard {

    sealed class GenerationCheckResult {
        /** Caller did not pass tree_generation (or passed null). */
        object NotRequested : GenerationCheckResult()

        /** Supplied tree_generation matches the current live generation. */
        data class Valid(val checkedGeneration: Long) : GenerationCheckResult()

        /** Caller passed a non-integer or malformed tree_generation value. */
        data class InvalidParam(val message: String) : GenerationCheckResult()

        /** Supplied tree_generation does not match current generation (or foreground changed). */
        data class Stale(
            val requestedGeneration: Long,
            val currentGeneration: Long,
            val bumpedDueToForegroundChange: Boolean = false
        ) : GenerationCheckResult() {
            val code: String = "stale_node"
            val message: String = "tree_generation $requestedGeneration is stale; current is $currentGeneration."
            val hint: String = "Re-read GET /api/screen and retry with the current generation."
        }
    }

    /**
     * Parses a raw JSON value into a strict integer Long, rejecting booleans,
     * non-numeric strings, NaN/Infinity, and fractional floats.
     */
    fun parseStrictLong(raw: Any?): Long? {
        return when (raw) {
            is Byte -> raw.toLong()
            is Short -> raw.toLong()
            is Int -> raw.toLong()
            is Long -> raw
            is Number -> {
                val d = raw.toDouble()
                if (!d.isFinite() || d % 1.0 != 0.0) null else d.toLong()
            }
            is String -> raw.trim().toLongOrNull()
            else -> null
        }
    }

    /**
     * Validates a caller-supplied tree_generation against the current generation
     * BEFORE any key/node resolution or side effect occurs.
     *
     * Rules:
     * - Omitted / null -> NotRequested
     * - Non-integer -> InvalidParam (422)
     * - reqGen <= 0 OR reqGen != currentGen -> Stale (409 stale_node)
     * - Foreground package changed externally since last snapshot -> Stale with currentGen + 1
     * - Otherwise -> Valid(reqGen)
     */
    fun checkGeneration(
        hasParam: Boolean,
        isNull: Boolean,
        rawValue: Any?,
        currentGen: Long,
        lastSnapshotFgPkg: String = "",
        liveFgPkg: String = ""
    ): GenerationCheckResult {
        if (!hasParam || isNull) return GenerationCheckResult.NotRequested

        val reqGen = parseStrictLong(rawValue)
            ?: return GenerationCheckResult.InvalidParam("tree_generation must be an integer.")

        if (reqGen <= 0L || reqGen != currentGen) {
            return GenerationCheckResult.Stale(
                requestedGeneration = reqGen,
                currentGeneration = currentGen,
                bumpedDueToForegroundChange = false
            )
        }

        if (lastSnapshotFgPkg.isNotEmpty() &&
            lastSnapshotFgPkg != "unknown" &&
            liveFgPkg.isNotEmpty() &&
            liveFgPkg != "unknown" &&
            liveFgPkg != lastSnapshotFgPkg
        ) {
            return GenerationCheckResult.Stale(
                requestedGeneration = reqGen,
                currentGeneration = currentGen + 1L,
                bumpedDueToForegroundChange = true
            )
        }

        return GenerationCheckResult.Valid(reqGen)
    }

    /**
     * Matches live node text against an IndexedNode's captured text without falsely
     * matching non-empty live text when targetText is empty.
     */
    fun matchesCapturedText(liveText: String, targetText: String, targetFullLength: Int): Boolean {
        return if (targetFullLength > targetText.length) {
            liveText.startsWith(targetText)
        } else {
            liveText == targetText
        }
    }

    /**
     * Honest masked/password verification check: never accepts an empty/hint field
     * or wrong length when non-empty text was requested.
     */
    fun verifyMaskedLength(
        expectedText: String,
        actualAfter: String?,
        showingHint: Boolean,
        allowAppend: Boolean
    ): Boolean {
        if (expectedText.isEmpty()) return actualAfter.isNullOrEmpty()
        if (showingHint || actualAfter == null) return false
        return if (allowAppend) {
            actualAfter.length >= expectedText.length
        } else {
            actualAfter.length == expectedText.length
        }
    }

    /**
     * Normalizes a list of raw key names, trimming and dropping blanks.
     */
    fun normalizeKeys(rawKeys: List<String>): List<String> =
        rawKeys.map { it.trim().uppercase() }.filter { it.isNotEmpty() }

    data class WindowHitInfo(
        val packageName: String,
        val type: String,
        val title: String,
        val left: Int,
        val top: Int,
        val right: Int,
        val bottom: Int,
        val active: Boolean
    )

    data class DeliveryVerdict(
        val injected: Boolean,
        val delivered: Boolean,
        val changed: Boolean,
        val effect: String,
        val possiblyBlocked: Boolean,
        val blockedBy: String?
    )

    private val STRICT_TOUCH_PROTECTED_PACKAGES = setOf(
        "com.android.packageinstaller",
        "com.google.android.packageinstaller",
        "com.samsung.android.packageinstaller",
        "com.android.permissioncontroller",
        "com.google.android.permissioncontroller"
    )

    private val CHROME_TITLES = setOf(
        "navigation bar", "status bar", "edge panel", "smart sidebar", "one hand operation"
    )

    private fun isChromeStrip(win: WindowHitInfo, screenH: Int): Boolean {
        val tLower = win.title.lowercase()
        if (CHROME_TITLES.any { tLower.contains(it) }) return true
        val h = win.bottom - win.top
        if (win.packageName == "com.android.systemui" && win.type == "system" && screenH > 0 && h < (screenH * 0.14f).toInt()) {
            return true
        }
        return false
    }

    /**
     * Identifies whether a gesture landed on a genuinely touch-protected window
     * (package installer, permission controller, or an active full-screen SystemUI dialog),
     * NEVER falsely flagging status bar, navigation bar, or inactive overlays.
     */
    fun findProtectedTargetPackage(
        windows: List<WindowHitInfo>,
        foregroundPackage: String,
        screenH: Int,
        tapX: Int? = null,
        tapY: Int? = null
    ): String? {
        if (tapX != null && tapY != null) {
            val hitWin = windows.firstOrNull { win ->
                win.type != "input_method" &&
                    !isChromeStrip(win, screenH) &&
                    tapX in win.left..win.right &&
                    tapY in win.top..win.bottom &&
                    (win.active || win.packageName in STRICT_TOUCH_PROTECTED_PACKAGES || win.type == "application")
            }
            if (hitWin != null) {
                if (hitWin.packageName in STRICT_TOUCH_PROTECTED_PACKAGES) return hitWin.packageName
                if (hitWin.packageName == "com.android.systemui" && hitWin.active) return hitWin.packageName
                return null
            }
        }

        if (foregroundPackage in STRICT_TOUCH_PROTECTED_PACKAGES) {
            return foregroundPackage
        }
        val activeWin = windows.firstOrNull { it.active && it.type != "input_method" && !isChromeStrip(it, screenH) }
        if (activeWin != null) {
            if (activeWin.packageName in STRICT_TOUCH_PROTECTED_PACKAGES) return activeWin.packageName
            if (activeWin.packageName == "com.android.systemui" && foregroundPackage == "com.android.systemui") {
                return activeWin.packageName
            }
        }
        return null
    }

    /**
     * Separates gesture/action injection from observable screen change:
     * - injected: true whenever Android accepted/completed the gesture or accessibility action
     * - changed: strictly derived from screen_hash difference
     * - effect: app_changed | ime_or_system_changed | no_change
     * - delivered: true when injected and NOT blocked by a real touch-protected dialog
     */
    fun computeDeliveryVerdict(
        injected: Boolean,
        usedGestureOnly: Boolean,
        treeChanged: Boolean,
        appChanged: Boolean,
        eventFired: Boolean,
        afterWindows: List<WindowHitInfo>,
        foregroundPackage: String,
        screenH: Int,
        tapX: Int? = null,
        tapY: Int? = null
    ): DeliveryVerdict {
        val effect = when {
            appChanged -> "app_changed"
            treeChanged -> "ime_or_system_changed"
            else -> "no_change"
        }
        val protectedPkg = if (injected && usedGestureOnly && !treeChanged && !eventFired) {
            findProtectedTargetPackage(afterWindows, foregroundPackage, screenH, tapX, tapY)
        } else {
            null
        }
        val possiblyBlocked = protectedPkg != null
        return DeliveryVerdict(
            injected = injected,
            delivered = injected && !possiblyBlocked,
            changed = treeChanged,
            effect = effect,
            possiblyBlocked = possiblyBlocked,
            blockedBy = protectedPkg
        )
    }
}
