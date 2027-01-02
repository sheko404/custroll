package com.aibridge.android

import android.accessibilityservice.AccessibilityService
import android.accessibilityservice.GestureDescription
import android.app.ActivityManager
import android.app.KeyguardManager
import android.app.Notification
import android.content.IntentFilter
import android.media.AudioManager
import android.net.ConnectivityManager
import android.net.NetworkCapabilities
import android.os.BatteryManager
import android.content.ClipData
import android.content.ClipboardManager
import android.content.ContentUris
import android.content.ContentValues
import android.content.Context
import android.content.Intent
import android.content.pm.PackageManager
import android.graphics.Bitmap
import android.graphics.Canvas
import android.graphics.Color
import android.graphics.Paint
import android.graphics.Path
import android.graphics.RectF
import android.graphics.Typeface
import androidx.core.content.ContextCompat
import android.net.Uri
import android.os.Build
import android.os.Bundle
import android.os.Environment
import android.os.Handler
import android.os.Looper
import android.os.PowerManager
import android.provider.MediaStore
import android.provider.Settings
import android.util.Base64
import android.util.DisplayMetrics
import android.view.Display
import android.view.Surface
import android.view.WindowManager
import android.view.accessibility.AccessibilityEvent
import android.view.accessibility.AccessibilityNodeInfo
import android.webkit.MimeTypeMap
import okhttp3.MediaType.Companion.toMediaType
import okhttp3.OkHttpClient
import okhttp3.Request
import okhttp3.RequestBody.Companion.toRequestBody
import org.json.JSONArray
import org.json.JSONObject
import java.io.ByteArrayOutputStream
import java.io.File
import java.util.UUID
import java.util.concurrent.CountDownLatch
import java.util.concurrent.TimeUnit
import java.util.concurrent.atomic.AtomicLong
import java.util.concurrent.atomic.AtomicReference

class BridgeAccessibilityService : AccessibilityService() {

    companion object {
        @Volatile
        var instance: BridgeAccessibilityService? = null

        private val TOUCH_PROTECTED_PACKAGES = setOf(
            "com.android.packageinstaller",
            "com.google.android.packageinstaller",
            "com.samsung.android.packageinstaller",
            "com.android.permissioncontroller",
            "com.google.android.permissioncontroller",
            "com.android.systemui"
        )
    }

    @Volatile
    private var lastNodes: Map<Int, IndexedNode> = emptyMap()

    @Volatile
    private var lastNodesByKey: Map<String, IndexedNode> = emptyMap()

    @Volatile
    private var lastScreenHash: String = ""

    @Volatile
    private var lastSnapshotFgPkg: String = ""

    private val screenVersion = AtomicLong(0L)
    private val treeGeneration = AtomicLong(0L)
    private val lastEventTimeMs = AtomicLong(System.currentTimeMillis())
    private val lastReviveAttemptMs = AtomicLong(0L)
    private val mainHandler = Handler(Looper.getMainLooper())

    @Volatile
    private var lastScreenshotMeta: ScreenshotMeta? = null

    private fun maybeReviveForegroundBridge() {
        if (!BridgeConfig.isWantConnected(this) || BridgeConfig.isBridgeRunning) return
        if (BridgeConfig.getToken(this).isBlank()) return
        val now = System.currentTimeMillis()
        val prev = lastReviveAttemptMs.get()
        if (now - prev < 30_000L) return
        if (!lastReviveAttemptMs.compareAndSet(prev, now)) return
        try {
            val svcIntent = Intent(this, BridgeForegroundService::class.java).apply {
                action = BridgeForegroundService.ACTION_START
            }
            ContextCompat.startForegroundService(this, svcIntent)
            BridgeConfig.log("Accessibility Service revived Custroll bridge.")
        } catch (_: Exception) {
        }
    }

    override fun onServiceConnected() {
        super.onServiceConnected()
        instance = this
        BridgeConfig.log("Accessibility Service connected.")
        maybeReviveForegroundBridge()
    }

    override fun onAccessibilityEvent(event: AccessibilityEvent?) {
        if (event == null) return
        if (!BridgeConfig.isBridgeRunning && BridgeConfig.isWantConnected(this)) {
            maybeReviveForegroundBridge()
        }
        val t = event.eventType
        if (t == AccessibilityEvent.TYPE_WINDOW_STATE_CHANGED ||
            t == AccessibilityEvent.TYPE_WINDOW_CONTENT_CHANGED ||
            t == AccessibilityEvent.TYPE_WINDOWS_CHANGED
        ) {
            lastEventTimeMs.set(System.currentTimeMillis())
            screenVersion.incrementAndGet()
        } else if (t == AccessibilityEvent.TYPE_NOTIFICATION_STATE_CHANGED) {
            val pkg = event.packageName?.toString() ?: "unknown"
            val parcel = event.parcelableData
            if (parcel is Notification) {
                val extras = parcel.extras
                val title = AccessibilityTreeParser.cleanText(extras?.getCharSequence(Notification.EXTRA_TITLE))
                val bigText = AccessibilityTreeParser.cleanText(extras?.getCharSequence(Notification.EXTRA_BIG_TEXT))
                val bodyText = bigText.ifEmpty {
                    AccessibilityTreeParser.cleanText(extras?.getCharSequence(Notification.EXTRA_TEXT))
                }.ifEmpty {
                    event.text.map { AccessibilityTreeParser.cleanText(it) }.filter { it.isNotEmpty() }.joinToString(" ")
                }
                val subText = AccessibilityTreeParser.cleanText(extras?.getCharSequence(Notification.EXTRA_SUB_TEXT))
                NotificationStore.recordNotification(
                    packageName = pkg,
                    title = title,
                    text = bodyText,
                    subText = subText,
                    source = "accessibility_events"
                )
            } else {
                val toastText = event.text
                    .map { AccessibilityTreeParser.cleanText(it) }
                    .filter { it.isNotEmpty() }
                    .joinToString(" ")
                if (toastText.isNotEmpty()) {
                    NotificationStore.recordToast(pkg, toastText)
                }
            }
        }
    }

    override fun onInterrupt() {
        BridgeConfig.log("Accessibility Service interrupted.")
    }

    override fun onDestroy() {
        super.onDestroy()
        if (instance === this) {
            instance = null
        }
        BridgeConfig.log("Accessibility Service disconnected.")
    }

    fun getScreenSize(): Pair<Int, Int> {
        val wm = getSystemService(WINDOW_SERVICE) as WindowManager
        return if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.R) {
            // maximumWindowMetrics matches full physical display bounds used by takeScreenshot() & dispatchGesture()
            val bounds = wm.maximumWindowMetrics.bounds
            Pair(bounds.width(), bounds.height())
        } else {
            @Suppress("DEPRECATION")
            val dm = DisplayMetrics()
            @Suppress("DEPRECATION")
            wm.defaultDisplay.getRealMetrics(dm)
            Pair(dm.widthPixels, dm.heightPixels)
        }
    }

    private fun getRotationDegrees(): Int {
        val rot = try {
            if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.R) {
                display?.rotation ?: Surface.ROTATION_0
            } else {
                @Suppress("DEPRECATION")
                (getSystemService(WINDOW_SERVICE) as WindowManager).defaultDisplay.rotation
            }
        } catch (_: Exception) {
            Surface.ROTATION_0
        }
        return when (rot) {
            Surface.ROTATION_90 -> 90
            Surface.ROTATION_180 -> 180
            Surface.ROTATION_270 -> 270
            else -> 0
        }
    }

    private fun parseExcludePackages(params: JSONObject): Set<String> {
        val raw = params.optString("exclude_packages", "").trim()
        if (raw.isEmpty()) return emptySet()
        return raw.split(",").map { it.trim() }.filter { it.isNotEmpty() }.toSet()
    }

    private fun captureSnapshot(
        full: Boolean = false,
        filter: String = "",
        excludePackages: Set<String> = emptySet(),
        bumpGeneration: Boolean = false,
        hideSensitive: Boolean = BridgeConfig.isHideSensitiveEnabled(this)
    ): ScreenSnapshot {
        val (w, h) = getScreenSize()
        val snap = AccessibilityTreeParser.parseAllWindows(
            windows, rootInActiveWindow, w, h, full, filter, excludePackages, hideSensitive
        )
        if (snap.screenHash != lastScreenHash) {
            lastScreenHash = snap.screenHash
            screenVersion.incrementAndGet()
        }
        if (bumpGeneration && (snap.windows.isNotEmpty() || snap.nodes.isNotEmpty())) {
            treeGeneration.incrementAndGet()
            lastNodes = snap.nodes.associateBy { it.id }
            lastNodesByKey = snap.nodes.associateBy { it.key }
            if (snap.foregroundPackage.isNotEmpty() && snap.foregroundPackage != "unknown") {
                lastSnapshotFgPkg = snap.foregroundPackage
            }
        }
        return snap
    }

    /**
     * Validates an optional caller-supplied tree_generation BEFORE any key/node resolution
     * or side effect. Returns Pair(checkedGenOrNull, errorJsonOrNull).
     */
    private fun checkTreeGeneration(params: JSONObject): Pair<Long?, JSONObject?> {
        val hasParam = params.has("tree_generation")
        val isNull = !hasParam || params.isNull("tree_generation")
        val rawVal = if (hasParam && !isNull) params.opt("tree_generation") else null
        val curGen = treeGeneration.get()
        val liveFgPkg = if (hasParam && !isNull) {
            AccessibilityTreeParser.getForegroundPackage(windows, rootInActiveWindow)
        } else {
            ""
        }

        return when (val verdict = TreeGuard.checkGeneration(
            hasParam = hasParam,
            isNull = isNull,
            rawValue = rawVal,
            currentGen = curGen,
            lastSnapshotFgPkg = lastSnapshotFgPkg,
            liveFgPkg = liveFgPkg
        )) {
            is TreeGuard.GenerationCheckResult.NotRequested -> Pair(null, null)
            is TreeGuard.GenerationCheckResult.Valid -> Pair(verdict.checkedGeneration, null)
            is TreeGuard.GenerationCheckResult.InvalidParam -> Pair(
                null,
                errorJson("invalid_params", verdict.message, "Pass an integer tree_generation from GET /api/screen or GET /api/find.")
            )
            is TreeGuard.GenerationCheckResult.Stale -> {
                val reportedCurGen = if (verdict.bumpedDueToForegroundChange) {
                    val bumped = treeGeneration.incrementAndGet()
                    if (liveFgPkg.isNotEmpty() && liveFgPkg != "unknown") {
                        lastSnapshotFgPkg = liveFgPkg
                    }
                    bumped
                } else {
                    verdict.currentGeneration
                }
                Pair(
                    null,
                    errorJson(
                        verdict.code,
                        "tree_generation ${verdict.requestedGeneration} is stale; current is $reportedCurGen.",
                        verdict.hint,
                        JSONObject().put("current_tree_generation", reportedCurGen)
                    )
                )
            }
        }
    }

    private fun attachGenerationMeta(data: JSONObject, checkedGen: Long?) {
        data.put("tree_generation", treeGeneration.get())
        if (checkedGen != null) {
            data.put("tree_generation_checked", checkedGen)
        }
    }

    private fun attachOptionalThumbnail(
        params: JSONObject,
        data: JSONObject,
        markerX: Int? = null,
        markerY: Int? = null
    ) {
        if (!params.optBoolean("thumbnail", false)) return
        val scale = params.optDouble("thumbnail_scale", 0.35).coerceIn(0.1, 0.9)
        val quality = params.optInt("thumbnail_quality", 55).coerceIn(10, 95)
        val shot = cmdScreenshot(JSONObject().apply {
            put("scale", scale)
            put("quality", quality)
            put("format", "webp")
            put("grid", params.optBoolean("thumbnail_grid", false))
            if (markerX != null && markerY != null) {
                put("marker_x", markerX)
                put("marker_y", markerY)
            }
        })
        if (shot.optBoolean("ok", false) && shot.has("data")) {
            data.put("thumbnail", shot.getJSONObject("data"))
        } else if (shot.has("error")) {
            data.put("thumbnail_error", shot.get("error"))
        }
    }

    fun handleCommand(command: String, params: JSONObject): JSONObject {
        return try {
            when (command) {
                "get_tree" -> cmdGetTree(params)
                "screen" -> cmdScreen(params)
                "find" -> cmdFind(params)
                "state" -> cmdState()
                "about" -> cmdAbout()
                "packages" -> cmdPackages(params)
                "wait" -> cmdWait(params)
                "screenshot" -> cmdScreenshot(params)
                "click" -> cmdClick(params)
                "tap" -> cmdTap(params)
                "type" -> cmdType(params)
                "clipboard_set" -> cmdClipboardSet(params)
                "clipboard_get" -> cmdClipboardGet()
                "clipboard_clear" -> cmdClipboardClear()
                "paste" -> cmdPaste(params)
                "swipe" -> cmdSwipe(params)
                "scroll_until" -> cmdScrollUntil(params)
                "action" -> cmdAction(params)
                "key" -> cmdKey(params)
                "reset" -> cmdReset()
                "force_stop" -> cmdForceStop(params)
                "launch" -> cmdLaunch(params)
                "open_file" -> cmdOpenFile(params)
                "open_url" -> cmdOpenUrl(params)
                "receive_file" -> cmdReceiveFile(params)
                "list_files" -> cmdListFiles(params)
                "pull_file" -> cmdPullFile(params)
                "notifications" -> cmdNotifications(params)
                "toasts" -> cmdToasts(params)
                "device_info" -> cmdDeviceInfo()
                "incoming_call" -> cmdIncomingCall(params)
                "cancel_call" -> cmdCancelCall(params)
                "hold_and_drag" -> cmdHoldAndDrag(params)
                "gesture" -> cmdGesture(params)
                "batch" -> cmdBatch(params)
                else -> errorJson("invalid_params", "Unknown command: $command", "Check /agent-guide for supported commands.")
            }
        } catch (e: Exception) {
            errorJson("internal_error", "Exception in $command: ${e.message}", "")
        }
    }

    private fun okJson(data: JSONObject): JSONObject = JSONObject().apply {
        put("ok", true)
        put("data", data)
    }

    private fun errorJson(
        code: String,
        message: String,
        hint: String = "",
        extra: JSONObject? = null
    ): JSONObject = JSONObject().apply {
        put("ok", false)
        put("error", JSONObject().apply {
            put("code", code)
            put("message", message)
            if (hint.isNotEmpty()) put("hint", hint)
        })
        if (extra != null) put("data", extra)
    }

    private fun attachDeliveryVerdict(
        data: JSONObject,
        beforeSnap: ScreenSnapshot,
        beforeVer: Long,
        usedGestureOnly: Boolean,
        fallbackUsed: Boolean = false,
        settleMs: Long = 160L,
        tapX: Int? = null,
        tapY: Int? = null
    ) {
        if (settleMs > 0) Thread.sleep(settleMs)
        val (_, screenH) = getScreenSize()
        val afterSnap = captureSnapshot(bumpGeneration = false)
        val afterVer = screenVersion.get()
        val treeChanged = (afterSnap.screenHash != beforeSnap.screenHash)
        val appChanged = (afterSnap.appHash != beforeSnap.appHash) || (afterSnap.foregroundPackage != beforeSnap.foregroundPackage)
        val eventFired = (afterVer != beforeVer)

        val changedWins = JSONArray()
        val allPkgs = beforeSnap.windowHashes.keys + afterSnap.windowHashes.keys
        for (p in allPkgs) {
            if (beforeSnap.windowHashes[p] != afterSnap.windowHashes[p]) {
                changedWins.put(p)
            }
        }

        val hitWindows = afterSnap.windows.map { w ->
            TreeGuard.WindowHitInfo(
                packageName = w.packageName,
                type = w.type,
                title = w.title,
                left = w.bounds.left,
                top = w.bounds.top,
                right = w.bounds.right,
                bottom = w.bounds.bottom,
                active = w.active
            )
        }
        val verdict = TreeGuard.computeDeliveryVerdict(
            injected = true,
            usedGestureOnly = usedGestureOnly,
            treeChanged = treeChanged,
            appChanged = appChanged,
            eventFired = eventFired,
            afterWindows = hitWindows,
            foregroundPackage = afterSnap.foregroundPackage,
            screenH = screenH,
            tapX = tapX,
            tapY = tapY
        )

        if (appChanged) {
            treeGeneration.incrementAndGet()
            if (afterSnap.foregroundPackage.isNotEmpty() && afterSnap.foregroundPackage != "unknown") {
                lastSnapshotFgPkg = afterSnap.foregroundPackage
            }
        }

        data.put("injected", verdict.injected)
        data.put("delivered", verdict.delivered)
        data.put("changed", verdict.changed)
        data.put("fallback_used", fallbackUsed)
        data.put("screen_hash_before", beforeSnap.screenHash)
        data.put("screen_hash", afterSnap.screenHash)
        data.put("screen_version", afterVer)
        data.put("tree_generation", treeGeneration.get())
        data.put("screen_changed", treeChanged)
        data.put("tree_changed", treeChanged)
        data.put("app_changed", appChanged)
        data.put("effect", verdict.effect)
        data.put("changed_windows", changedWins)
        data.put("event_fired", eventFired)
        data.put("ime_up", afterSnap.imeUp)
        data.put("foreground_package", afterSnap.foregroundPackage)
        if (afterSnap.focusedNode != null) {
            data.put("focused_node", afterSnap.focusedNode.toJson())
        }
        if (verdict.possiblyBlocked && verdict.blockedBy != null) {
            data.put("possibly_blocked", true)
            data.put("blocked_by", verdict.blockedBy)
            data.put("reason", "window_obscured_or_touch_protected")
        }
    }

    // =========================================================================
    // G2, G7: Multi-window tree, screen summary, find, state, about, packages
    // =========================================================================
    private fun cmdGetTree(params: JSONObject): JSONObject {
        val (w, h) = getScreenSize()
        val full = params.optBoolean("full", false)
        val filter = params.optString("filter", "")
        val excludes = parseExcludePackages(params)
        val hideSensitive = params.optBoolean("hide_sensitive", BridgeConfig.isHideSensitiveEnabled(this))
        val snap = captureSnapshot(full = full, filter = filter, excludePackages = excludes, bumpGeneration = true, hideSensitive = hideSensitive)
        if (snap.windows.isEmpty() && snap.nodes.isEmpty()) {
            return errorJson(
                "no_window",
                "No active window root available.",
                "A transient OS chooser or protected overlay may be transitioning. Retry or use GET /api/screenshot."
            )
        }
        val nodesArr = JSONArray()
        for (n in snap.nodes) nodesArr.put(n.toJson(hideSensitive))
        val winsArr = JSONArray()
        for (win in snap.windows) winsArr.put(win.toJson())

        return okJson(JSONObject().apply {
            put("package", snap.foregroundPackage)
            put("foreground_package", snap.foregroundPackage)
            put("ime_up", snap.imeUp)
            put("screen_width", w)
            put("screen_height", h)
            put("rotation", getRotationDegrees())
            put("screen_hash", snap.screenHash)
            put("app_hash", snap.appHash)
            put("screen_version", screenVersion.get())
            put("tree_generation", treeGeneration.get())
            put("windows", winsArr)
            put("nodes", nodesArr)
        })
    }

    private fun cmdScreen(params: JSONObject): JSONObject {
        val (w, h) = getScreenSize()
        val full = params.optBoolean("full", false)
        val filter = params.optString("filter", "")
        val excludes = parseExcludePackages(params)
        val hideSensitive = params.optBoolean("hide_sensitive", BridgeConfig.isHideSensitiveEnabled(this))
        val snap = captureSnapshot(full = full, filter = filter, excludePackages = excludes, bumpGeneration = true, hideSensitive = hideSensitive)
        if (snap.windows.isEmpty() && snap.nodes.isEmpty()) {
            return errorJson(
                "no_window",
                "No active window root available.",
                "A transient OS chooser or protected overlay may be transitioning. Retry or use GET /api/screenshot."
            )
        }
        val km = getSystemService(Context.KEYGUARD_SERVICE) as KeyguardManager
        val pm = getSystemService(Context.POWER_SERVICE) as PowerManager

        val nodesArr = JSONArray()
        for (n in snap.nodes) nodesArr.put(n.toJson(hideSensitive))
        val winsArr = JSONArray()
        for (win in snap.windows) winsArr.put(win.toJson())

        return okJson(JSONObject().apply {
            put("foreground_package", snap.foregroundPackage)
            put("keyguard_locked", km.isKeyguardLocked)
            put("screen_interactive", pm.isInteractive)
            put("ime_up", snap.imeUp)
            put("screen_width", w)
            put("screen_height", h)
            put("rotation", getRotationDegrees())
            put("screen_hash", snap.screenHash)
            put("app_hash", snap.appHash)
            put("screen_version", screenVersion.get())
            put("tree_generation", treeGeneration.get())
            if (snap.focusedNode != null) {
                put("focused_node", snap.focusedNode.toJson(hideSensitive))
            }
            put("windows", winsArr)
            put("nodes", nodesArr)
        })
    }

    private fun cmdFind(params: JSONObject): JSONObject {
        val query = AccessibilityTreeParser.cleanText(params.optString("text", ""))
        val exact = params.optBoolean("exact", false)
        val filter = params.optString("filter", "")
        val pkgFilter = params.optString("package", "").trim().lowercase()
        val excludes = parseExcludePackages(params)
        val hideSensitive = params.optBoolean("hide_sensitive", BridgeConfig.isHideSensitiveEnabled(this))
        if (query.isEmpty()) {
            return errorJson("invalid_params", "'text' query parameter is required.")
        }
        val snap = captureSnapshot(filter = filter, excludePackages = excludes, bumpGeneration = true, hideSensitive = hideSensitive)
        val matched = snap.nodes.filter { n ->
            val pkgOk = pkgFilter.isEmpty() || n.packageName.lowercase() == pkgFilter || n.packageName.lowercase().contains(pkgFilter)
            val textOk = if (exact) {
                n.text.equals(query, ignoreCase = true) || n.desc.equals(query, ignoreCase = true)
            } else {
                n.text.contains(query, ignoreCase = true) ||
                    n.desc.contains(query, ignoreCase = true) ||
                    n.hint.contains(query, ignoreCase = true)
            }
            pkgOk && textOk
        }

        // 3.6: Rank foreground app matches first, other apps next, dialogs next, system chrome last
        fun rankScore(n: IndexedNode): Int = when {
            n.packageName == snap.foregroundPackage && n.windowType == "application" -> 0
            n.windowType == "application" -> 1
            n.windowType == "system" && n.packageName != "com.android.systemui" -> 2
            n.windowType == "input_method" -> 3
            else -> 4
        }
        val ranked = matched.sortedWith(compareBy<IndexedNode> { rankScore(it) }.thenBy { it.id })

        val arr = JSONArray()
        for (m in ranked) arr.put(m.toJson(hideSensitive))
        return okJson(JSONObject().apply {
            put("query", query)
            put("exact", exact)
            put("count", ranked.size)
            put("tree_generation", treeGeneration.get())
            put("screen_hash", snap.screenHash)
            put("matches", arr)
        })
    }

    private fun cmdState(): JSONObject {
        val (w, h) = getScreenSize()
        val snap = captureSnapshot(bumpGeneration = false)
        val km = getSystemService(Context.KEYGUARD_SERVICE) as KeyguardManager
        val pm = getSystemService(Context.POWER_SERVICE) as PowerManager
        val winsArr = JSONArray()
        for (win in snap.windows) winsArr.put(win.toJson())

        return okJson(JSONObject().apply {
            put("foreground_package", snap.foregroundPackage)
            put("keyguard_locked", km.isKeyguardLocked)
            put("screen_interactive", pm.isInteractive)
            put("ime_up", snap.imeUp)
            put("screen_width", w)
            put("screen_height", h)
            put("rotation", getRotationDegrees())
            put("screen_hash", snap.screenHash)
            put("app_hash", snap.appHash)
            put("screen_version", screenVersion.get())
            put("tree_generation", treeGeneration.get())
            put("last_event_age_ms", System.currentTimeMillis() - lastEventTimeMs.get())
            put("windows", winsArr)
        })
    }

    private fun cmdAbout(): JSONObject {
        val (w, h) = getScreenSize()
        val dm = resources.displayMetrics
        val pInfo = try { packageManager.getPackageInfo(packageName, 0) } catch (_: Exception) { null }
        val vCode = if (pInfo != null && Build.VERSION.SDK_INT >= Build.VERSION_CODES.P) pInfo.longVersionCode else 11L
        val vName = pInfo?.versionName ?: "3.7.0"

        return okJson(JSONObject().apply {
            put("app", "Custroll")
            put("version_name", vName)
            put("version_code", vCode)
            put("device_model", "${Build.MANUFACTURER} ${Build.MODEL}".trim())
            put("android_version", Build.VERSION.RELEASE ?: Build.VERSION.SDK_INT.toString())
            put("sdk_int", Build.VERSION.SDK_INT)
            put("screen_width", w)
            put("screen_height", h)
            put("density_dpi", dm.densityDpi)
            put("rotation", getRotationDegrees())
            put("coordinate_system", "raw_device_pixels_origin_top_left_current_rotation_unscaled")
            put("capabilities", JSONArray(listOf(
                "structured_error_envelope",
                "multi_window_tree",
                "stable_element_keys",
                "tree_generation_staleness_check",
                "find_and_click_by_text",
                "bidi_control_stripping",
                "delivery_verdict_injected_changed_effect_app_hash",
                "wait_idle_text_text_gone_screen_change_package",
                "text_verified_fallback_clipboard_ime",
                "clipboard_write_clear_honest_read",
                "batch_ops",
                "scroll_extent_and_scroll_until",
                "open_file_action_view",
                "finger_gestures_hold_and_drag",
                "screenshot_scale_factors_region_webp",
                "window_filter_app_exclude_packages",
                "ime_up_flag",
                "notifications_and_toasts_reader",
                "wait_notification_and_toast",
                "open_url_deep_links",
                "two_way_file_relay_list_and_pull",
                "inline_action_thumbnails",
                "device_telemetry",
                "notification_disconnect_kill_switch",
                "agent_incoming_call_audio_and_tts"
            )))
        })
    }

    private fun cmdPackages(params: JSONObject): JSONObject {
        val query = params.optString("q", "").trim().lowercase()
        val pm = packageManager
        val launchIntent = Intent(Intent.ACTION_MAIN, null).apply {
            addCategory(Intent.CATEGORY_LAUNCHER)
        }
        val launchablePkgs = pm.queryIntentActivities(launchIntent, PackageManager.MATCH_ALL)
            .map { it.activityInfo.packageName }
            .toSet()

        val installed = pm.getInstalledApplications(PackageManager.MATCH_ALL)
        val arr = JSONArray()
        for (app in installed) {
            val pkg = app.packageName
            val label = try { pm.getApplicationLabel(app).toString() } catch (_: Exception) { pkg }
            if (query.isNotEmpty() && !pkg.lowercase().contains(query) && !label.lowercase().contains(query)) {
                continue
            }
            arr.put(JSONObject().apply {
                put("package", pkg)
                put("label", label)
                put("launchable", launchablePkgs.contains(pkg))
            })
            if (arr.length() >= 300) break
        }
        return okJson(JSONObject().apply {
            put("count", arr.length())
            put("packages", arr)
        })
    }

    // =========================================================================
    // G3: Deterministic Wait Conditions (including text_gone)
    // =========================================================================
    private fun cmdWait(params: JSONObject): JSONObject {
        val until = params.optString("until", "idle").lowercase()
        val value = AccessibilityTreeParser.cleanText(params.optString("value", ""))
        val since = params.optString("since", "")
        val timeoutMs = params.optLong("timeout_ms", 5000L).coerceIn(100L, 30000L)
        val idleMs = params.optLong("idle_ms", 500L).coerceIn(100L, 5000L)

        val pkgFilter = params.optString("package", "").trim()
        val sinceMsParam = params.optLong("since_ms", 0L)
        if (until in listOf("text", "text_gone", "package", "notification", "toast") && value.isEmpty()) {
            return errorJson(
                "invalid_params",
                "'value' is required when until='$until'.",
                "Pass a non-empty 'value' query parameter (or '*' for any notification/toast)."
            )
        }

        val start = System.currentTimeMillis()
        val effectiveSinceMs = if (sinceMsParam > 0L) sinceMsParam else (start - 500L)
        val initialSnap = if (until == "screen_change" && since.isEmpty()) captureSnapshot() else null
        val targetSince = since.ifEmpty { initialSnap?.screenHash ?: "" }

        var matched = false
        var matchedNotice: CapturedNotice? = null
        var latestSnap = captureSnapshot()

        while (System.currentTimeMillis() - start < timeoutMs) {
            when (until) {
                "idle" -> {
                    val age = System.currentTimeMillis() - lastEventTimeMs.get()
                    if (age >= idleMs) {
                        latestSnap = captureSnapshot()
                        matched = true
                    }
                }
                "text" -> {
                    latestSnap = captureSnapshot()
                    val q = value.lowercase()
                    if (q.isNotEmpty() && latestSnap.nodes.any {
                            it.text.lowercase().contains(q) || it.desc.lowercase().contains(q)
                        }) {
                        matched = true
                    }
                }
                "text_gone" -> {
                    latestSnap = captureSnapshot()
                    val q = value.lowercase()
                    if (q.isNotEmpty() && latestSnap.nodes.none {
                            it.text.lowercase().contains(q) || it.desc.lowercase().contains(q)
                        }) {
                        matched = true
                    }
                }
                "screen_change" -> {
                    latestSnap = captureSnapshot()
                    if (targetSince.isNotEmpty() && latestSnap.screenHash != targetSince) {
                        matched = true
                    }
                }
                "package" -> {
                    latestSnap = captureSnapshot()
                    val q = value.lowercase()
                    if (q.isNotEmpty() && (
                            latestSnap.foregroundPackage.lowercase() == q ||
                                latestSnap.foregroundPackage.lowercase().contains(q)
                            )) {
                        matched = true
                    }
                }
                "notification" -> {
                    val hideSensitive = params.optBoolean("hide_sensitive", BridgeConfig.isHideSensitiveEnabled(this))
                    val listener = BridgeNotificationListenerService.instance
                    val found = if (listener != null) {
                        NotificationStore.mergeActiveAndRecent(
                            listener.getActiveNotices(hideSensitive), effectiveSinceMs, pkgFilter, value, 1, hideSensitive
                        ).firstOrNull()
                    } else {
                        NotificationStore.queryNotifications(effectiveSinceMs, pkgFilter, value, 1, hideSensitive).firstOrNull()
                    }
                    if (found != null) {
                        matchedNotice = found
                        latestSnap = captureSnapshot(hideSensitive = hideSensitive)
                        matched = true
                    }
                }
                "toast" -> {
                    val hideSensitive = params.optBoolean("hide_sensitive", BridgeConfig.isHideSensitiveEnabled(this))
                    val found = NotificationStore.queryToasts(effectiveSinceMs, pkgFilter, value, 1, hideSensitive).firstOrNull()
                    if (found != null) {
                        matchedNotice = found
                        latestSnap = captureSnapshot(hideSensitive = hideSensitive)
                        matched = true
                    }
                }
                else -> return errorJson(
                    "invalid_params",
                    "Unsupported wait condition: $until",
                    "Use idle, text, text_gone, screen_change, package, notification, or toast."
                )
            }
            if (matched) break
            Thread.sleep(120)
        }

        val elapsed = System.currentTimeMillis() - start
        return okJson(JSONObject().apply {
            put("until", until)
            put("matched", matched)
            put("timed_out", !matched)
            put("elapsed_ms", elapsed)
            put("screen_hash", latestSnap.screenHash)
            put("app_hash", latestSnap.appHash)
            put("screen_version", screenVersion.get())
            put("tree_generation", treeGeneration.get())
            put("ime_up", latestSnap.imeUp)
            put("foreground_package", latestSnap.foregroundPackage)
            if (matchedNotice != null) {
                put("match", noticeToJson(matchedNotice!!))
            }
        })
    }

    // =========================================================================
    // G7: Screenshot with scale_x, scale_y, region crop, WebP / JPEG
    // =========================================================================
    private fun drawCoordinateGrid(
        bitmap: Bitmap,
        originRawX: Int,
        originRawY: Int,
        spanRawW: Int,
        spanRawH: Int
    ): Int {
        val w = bitmap.width
        val h = bitmap.height
        val step = CoordinateMapper.chooseGridStep(minOf(spanRawW, spanRawH))
        val minorStep = (step / 2).coerceAtLeast(25)
        val canvas = Canvas(bitmap)

        val scaleX = w.toFloat() / spanRawW.coerceAtLeast(1).toFloat()
        val scaleY = h.toFloat() / spanRawH.coerceAtLeast(1).toFloat()

        val minorPaint = Paint(Paint.ANTI_ALIAS_FLAG).apply {
            color = Color.argb(55, 56, 189, 248)
            strokeWidth = 1f
        }
        val shadowLinePaint = Paint(Paint.ANTI_ALIAS_FLAG).apply {
            color = Color.argb(120, 0, 0, 0)
            strokeWidth = 2.4f
        }
        val majorLinePaint = Paint(Paint.ANTI_ALIAS_FLAG).apply {
            color = Color.argb(155, 56, 189, 248)
            strokeWidth = 1.2f
        }
        val pillPaint = Paint(Paint.ANTI_ALIAS_FLAG).apply {
            color = Color.argb(205, 10, 15, 28)
            style = Paint.Style.FILL
        }
        val textSizePx = (w * 0.024f).coerceIn(13f, 24f)
        val textPaint = Paint(Paint.ANTI_ALIAS_FLAG).apply {
            color = Color.WHITE
            textSize = textSizePx
            typeface = Typeface.create(Typeface.MONOSPACE, Typeface.BOLD)
        }
        val interTextPaint = Paint(Paint.ANTI_ALIAS_FLAG).apply {
            color = Color.argb(225, 250, 204, 21)
            textSize = (textSizePx * 0.78f).coerceAtLeast(10f)
            typeface = Typeface.create(Typeface.MONOSPACE, Typeface.BOLD)
        }

        // Minor lines
        val firstMinorX = ((originRawX / minorStep) + 1) * minorStep
        var rx = firstMinorX
        while (rx < originRawX + spanRawW) {
            if (rx % step != 0) {
                val px = (rx - originRawX) * scaleX
                canvas.drawLine(px, 0f, px, h.toFloat(), minorPaint)
            }
            rx += minorStep
        }
        val firstMinorY = ((originRawY / minorStep) + 1) * minorStep
        var ry = firstMinorY
        while (ry < originRawY + spanRawH) {
            if (ry % step != 0) {
                val py = (ry - originRawY) * scaleY
                canvas.drawLine(0f, py, w.toFloat(), py, minorPaint)
            }
            ry += minorStep
        }

        fun drawLabelPill(text: String, cx: Float, cy: Float, paint: Paint) {
            val tw = paint.measureText(text)
            val fm = paint.fontMetrics
            val th = fm.descent - fm.ascent
            val padX = 5f
            val padY = 2.5f
            val left = (cx - tw / 2f - padX).coerceIn(2f, (w - tw - padX * 2f - 2f).coerceAtLeast(2f))
            val top = (cy - th / 2f - padY).coerceIn(2f, (h - th - padY * 2f - 2f).coerceAtLeast(2f))
            val rect = RectF(left, top, left + tw + padX * 2f, top + th + padY * 2f)
            canvas.drawRoundRect(rect, 5f, 5f, pillPaint)
            canvas.drawText(text, left + padX, top + padY - fm.ascent, paint)
        }

        // Major vertical lines + top & bottom X labels
        val majorXs = mutableListOf<Pair<Int, Float>>()
        val firstMajorX = ((originRawX / step) + 1) * step
        rx = firstMajorX
        while (rx < originRawX + spanRawW) {
            val px = (rx - originRawX) * scaleX
            canvas.drawLine(px, 0f, px, h.toFloat(), shadowLinePaint)
            canvas.drawLine(px, 0f, px, h.toFloat(), majorLinePaint)
            drawLabelPill(rx.toString(), px, textSizePx + 6f, textPaint)
            drawLabelPill(rx.toString(), px, h - textSizePx - 6f, textPaint)
            majorXs.add(Pair(rx, px))
            rx += step
        }

        // Major horizontal lines + left & right Y labels
        val majorYs = mutableListOf<Pair<Int, Float>>()
        val firstMajorY = ((originRawY / step) + 1) * step
        ry = firstMajorY
        while (ry < originRawY + spanRawH) {
            val py = (ry - originRawY) * scaleY
            canvas.drawLine(0f, py, w.toFloat(), py, shadowLinePaint)
            canvas.drawLine(0f, py, w.toFloat(), py, majorLinePaint)
            val labelW = textPaint.measureText(ry.toString())
            drawLabelPill(ry.toString(), labelW / 2f + 8f, py, textPaint)
            drawLabelPill(ry.toString(), w - labelW / 2f - 8f, py, textPaint)
            majorYs.add(Pair(ry, py))
            ry += step
        }

        // Subtle intersection coordinate labels on alternating major grid intersections
        for ((xi, xPair) in majorXs.withIndex()) {
            for ((yi, yPair) in majorYs.withIndex()) {
                if ((xi + yi) % 2 == 0) {
                    drawLabelPill("${xPair.first},${yPair.first}", xPair.second, yPair.second, interTextPaint)
                }
            }
        }
        return step
    }

    private fun drawTapMarker(
        bitmap: Bitmap,
        rawX: Int,
        rawY: Int,
        originRawX: Int,
        originRawY: Int,
        spanRawW: Int,
        spanRawH: Int
    ) {
        val px = ((rawX - originRawX).toFloat() / spanRawW.coerceAtLeast(1).toFloat()) * bitmap.width
        val py = ((rawY - originRawY).toFloat() / spanRawH.coerceAtLeast(1).toFloat()) * bitmap.height
        val canvas = Canvas(bitmap)
        val r = (bitmap.width * 0.025f).coerceIn(10f, 22f)
        val outer = Paint(Paint.ANTI_ALIAS_FLAG).apply {
            color = Color.WHITE
            style = Paint.Style.STROKE
            strokeWidth = 4f
        }
        val inner = Paint(Paint.ANTI_ALIAS_FLAG).apply {
            color = Color.RED
            style = Paint.Style.STROKE
            strokeWidth = 2.2f
        }
        canvas.drawCircle(px, py, r, outer)
        canvas.drawCircle(px, py, r, inner)
        canvas.drawLine(px - r * 1.4f, py, px + r * 1.4f, py, outer)
        canvas.drawLine(px, py - r * 1.4f, px, py + r * 1.4f, outer)
        canvas.drawLine(px - r * 1.4f, py, px + r * 1.4f, py, inner)
        canvas.drawLine(px, py - r * 1.4f, px, py + r * 1.4f, inner)
    }

    private fun cmdScreenshot(params: JSONObject): JSONObject {
        if (Build.VERSION.SDK_INT < Build.VERSION_CODES.R) {
            return errorJson("unsupported", "Native screenshot requires Android 11 (API 30) or higher.")
        }
        val hideSensitive = params.optBoolean("hide_sensitive", BridgeConfig.isHideSensitiveEnabled(this))
        val fgPkg = AccessibilityTreeParser.getForegroundPackage(windows, rootInActiveWindow)
        if (hideSensitive && AccessibilityTreeParser.isSensitiveForeground(fgPkg)) {
            return errorJson("blocked", "Screenshots are paused while a password manager or credential prompt ($fgPkg) is in front.")
        }
        val quality = params.optInt("quality", 75).coerceIn(10, 100)
        val maxWidth = params.optInt("max_width", 1080).coerceIn(160, 2160)
        val scale = params.optDouble("scale", 0.0)
        val regionStr = params.optString("region", "").trim()
        val formatStr = params.optString("format", "jpeg").lowercase()
        val drawGrid = params.optBoolean("grid", false)
        val hasMarker = params.has("marker_x") && params.has("marker_y")
        val markerX = if (hasMarker) params.optInt("marker_x", -1) else -1
        val markerY = if (hasMarker) params.optInt("marker_y", -1) else -1
        val (screenW, screenH) = getScreenSize()

        val latch = CountDownLatch(1)
        val resultRef = AtomicReference<JSONObject>()

        takeScreenshot(
            Display.DEFAULT_DISPLAY,
            mainExecutor,
            object : TakeScreenshotCallback {
                override fun onSuccess(screenshot: ScreenshotResult) {
                    try {
                        val hwBuffer = screenshot.hardwareBuffer
                        val colorSpace = screenshot.colorSpace
                        val hwBitmap = Bitmap.wrapHardwareBuffer(hwBuffer, colorSpace)
                        hwBuffer.close()
                        if (hwBitmap == null) {
                            resultRef.set(errorJson("screenshot_failed", "Failed to wrap screenshot hardware buffer."))
                            return
                        }
                        var workBitmap = hwBitmap.copy(Bitmap.Config.ARGB_8888, false)
                        hwBitmap.recycle()

                        val fullBufW = workBitmap.width.coerceAtLeast(1)
                        val fullBufH = workBitmap.height.coerceAtLeast(1)
                        val bufToScreenX = screenW.toDouble() / fullBufW.toDouble()
                        val bufToScreenY = screenH.toDouble() / fullBufH.toDouble()

                        var regionOffsetX = 0
                        var regionOffsetY = 0
                        var spanRawW = screenW
                        var spanRawH = screenH
                        if (regionStr.isNotEmpty()) {
                            val parts = regionStr.split(",").mapNotNull { it.trim().toIntOrNull() }
                            if (parts.size == 4) {
                                // Map requested raw-screen region into hardware buffer pixel coordinates
                                val rxScreen = parts[0].coerceIn(0, screenW - 1)
                                val ryScreen = parts[1].coerceIn(0, screenH - 1)
                                val rwScreen = parts[2].coerceIn(1, screenW - rxScreen)
                                val rhScreen = parts[3].coerceIn(1, screenH - ryScreen)
                                val rxBuf = (rxScreen / bufToScreenX).toInt().coerceIn(0, fullBufW - 1)
                                val ryBuf = (ryScreen / bufToScreenY).toInt().coerceIn(0, fullBufH - 1)
                                val rwBuf = (rwScreen / bufToScreenX).toInt().coerceIn(1, fullBufW - rxBuf)
                                val rhBuf = (rhScreen / bufToScreenY).toInt().coerceIn(1, fullBufH - ryBuf)
                                regionOffsetX = rxScreen
                                regionOffsetY = ryScreen
                                spanRawW = rwScreen
                                spanRawH = rhScreen
                                val cropped = Bitmap.createBitmap(workBitmap, rxBuf, ryBuf, rwBuf, rhBuf)
                                workBitmap.recycle()
                                workBitmap = cropped
                            }
                        }

                        val sourceW = workBitmap.width
                        val sourceH = workBitmap.height

                        var finalBitmap = if (scale in 0.1..0.99) {
                            val tw = (sourceW * scale).toInt().coerceAtLeast(1)
                            val th = (sourceH * scale).toInt().coerceAtLeast(1)
                            val scaled = Bitmap.createScaledBitmap(workBitmap, tw, th, true)
                            workBitmap.recycle()
                            scaled
                        } else if (sourceW > maxWidth) {
                            val ratio = maxWidth.toFloat() / sourceW.toFloat()
                            val th = (sourceH * ratio).toInt().coerceAtLeast(1)
                            val scaled = Bitmap.createScaledBitmap(workBitmap, maxWidth, th, true)
                            workBitmap.recycle()
                            scaled
                        } else {
                            workBitmap
                        }

                        var gridStepPx = 0
                        if (drawGrid || (hasMarker && markerX >= 0 && markerY >= 0)) {
                            if (!finalBitmap.isMutable) {
                                val mut = finalBitmap.copy(Bitmap.Config.ARGB_8888, true)
                                finalBitmap.recycle()
                                finalBitmap = mut
                            }
                            if (drawGrid) {
                                gridStepPx = drawCoordinateGrid(finalBitmap, regionOffsetX, regionOffsetY, spanRawW, spanRawH)
                            }
                            if (hasMarker && markerX >= 0 && markerY >= 0) {
                                drawTapMarker(finalBitmap, markerX, markerY, regionOffsetX, regionOffsetY, spanRawW, spanRawH)
                            }
                        }

                        val baos = ByteArrayOutputStream()
                        val mime = if (formatStr == "webp") {
                            finalBitmap.compress(Bitmap.CompressFormat.WEBP_LOSSY, quality, baos)
                            "image/webp"
                        } else {
                            finalBitmap.compress(Bitmap.CompressFormat.JPEG, quality, baos)
                            "image/jpeg"
                        }
                        val imgW = finalBitmap.width
                        val imgH = finalBitmap.height
                        finalBitmap.recycle()

                        val scaleX = spanRawW.toDouble() / imgW.toDouble()
                        val scaleY = spanRawH.toDouble() / imgH.toDouble()

                        if (!hasMarker) {
                            lastScreenshotMeta = ScreenshotMeta(
                                screenW = screenW,
                                screenH = screenH,
                                sourceW = spanRawW,
                                sourceH = spanRawH,
                                imageW = imgW,
                                imageH = imgH,
                                regionOffsetX = regionOffsetX,
                                regionOffsetY = regionOffsetY
                            )
                        }

                        val b64 = Base64.encodeToString(baos.toByteArray(), Base64.NO_WRAP)
                        resultRef.set(okJson(JSONObject().apply {
                            put("mime_type", mime)
                            put("image_base64", b64)
                            put("screen_width", screenW)
                            put("screen_height", screenH)
                            put("image_width", imgW)
                            put("image_height", imgH)
                            put("scale_x", scaleX)
                            put("scale_y", scaleY)
                            put("grid", drawGrid)
                            if (gridStepPx > 0) put("grid_step_px", gridStepPx)
                            if (regionOffsetX > 0 || regionOffsetY > 0) {
                                put("region_offset_x", regionOffsetX)
                                put("region_offset_y", regionOffsetY)
                            }
                        }))
                    } catch (e: Exception) {
                        resultRef.set(errorJson("screenshot_failed", "Screenshot processing error: ${e.message}"))
                    } finally {
                        latch.countDown()
                    }
                }

                override fun onFailure(errorCode: Int) {
                    resultRef.set(errorJson(
                        "blocked",
                        "takeScreenshot failed with error code $errorCode.",
                        "The foreground window likely sets FLAG_SECURE (banking/DRM/password screen)."
                    ))
                    latch.countDown()
                }
            }
        )

        if (!latch.await(15, TimeUnit.SECONDS)) {
            return errorJson("timeout", "Screenshot timed out.")
        }
        return resultRef.get() ?: errorJson("screenshot_failed", "Screenshot returned null.")
    }

    // =========================================================================
    // Helper: Resolve target node by key, text (+index), or node_id (+tree_generation)
    // 3.1: Enforces staleness on EVERY path (keys included) and NEVER fires at stale coordinates.
    // 3.8: Returns not_found (404) when text search matches nothing.
    // 3.9: Safe package+role+text rebuild fallback when a key's view hash shifts on the same app.
    // =========================================================================
    private data class TargetResolution(
        val node: IndexedNode?,
        val error: JSONObject?,
        val keyRebound: Boolean = false,
        val fromLiveScreen: Boolean = true
    )

    private fun resolveTargetNode(
        params: JSONObject,
        allowTextSelector: Boolean = true
    ): TargetResolution {
        val keyParam = params.optString("key", "").trim()
        val textParam = if (allowTextSelector) AccessibilityTreeParser.cleanText(params.optString("text", "")) else ""
        val curGen = treeGeneration.get()

        // 1. Resolve by stable key against the LIVE screen (never fall back to stale coordinates!)
        if (keyParam.isNotEmpty()) {
            val liveSnap = captureSnapshot(bumpGeneration = false)
            val liveExact = liveSnap.nodes.firstOrNull { it.key == keyParam }
            if (liveExact != null) {
                return TargetResolution(liveExact, null, keyRebound = false, fromLiveScreen = true)
            }

            // 3.9: If key existed on the SAME foreground package with non-empty text/desc, try unique live (pkg, role, text, desc) fallback
            val prev = lastNodesByKey[keyParam]
            if (prev != null && prev.packageName == liveSnap.foregroundPackage &&
                (prev.text.isNotEmpty() || prev.desc.isNotEmpty())
            ) {
                val rebuiltMatches = liveSnap.nodes.filter { n ->
                    n.packageName == prev.packageName &&
                        n.role == prev.role &&
                        n.text == prev.text &&
                        n.desc == prev.desc
                }
                if (rebuiltMatches.size == 1) {
                    return TargetResolution(rebuiltMatches[0], null, keyRebound = true, fromLiveScreen = true)
                }
            }

            // 3.1: Reject stale key cleanly with 409 stale_key (never click old coordinates!)
            return TargetResolution(
                null,
                errorJson(
                    "stale_key",
                    "Element key '$keyParam' is no longer present on the current screen (foreground=${liveSnap.foregroundPackage}, tree_generation=$curGen).",
                    "Re-read GET /api/screen to obtain fresh keys.",
                    JSONObject().apply {
                        put("current_tree_generation", curGen)
                        put("foreground_package", liveSnap.foregroundPackage)
                        put("screen_hash", liveSnap.screenHash)
                    }
                )
            )
        }

        // 2. Resolve by text (+ optional index, exact, filter, package)
        if (textParam.isNotEmpty()) {
            val exact = params.optBoolean("exact", false)
            val filter = params.optString("filter", "")
            val pkgFilter = params.optString("package", "").trim().lowercase()
            val liveSnap = captureSnapshot(filter = filter, bumpGeneration = false)
            val matched = liveSnap.nodes.filter { n ->
                val pkgOk = pkgFilter.isEmpty() || n.packageName.lowercase() == pkgFilter || n.packageName.lowercase().contains(pkgFilter)
                val textOk = if (exact) {
                    n.text.equals(textParam, ignoreCase = true) || n.desc.equals(textParam, ignoreCase = true)
                } else {
                    n.text.contains(textParam, ignoreCase = true) || n.desc.contains(textParam, ignoreCase = true)
                }
                pkgOk && textOk
            }
            if (matched.isEmpty()) {
                // 3.8: Use not_found (404) when text search matches nothing
                return TargetResolution(
                    null,
                    errorJson(
                        "not_found",
                        "No element matching text '$textParam'.",
                        "Call GET /api/find?text=... or GET /api/screen."
                    )
                )
            }
            val matches = matched.sortedWith(
                compareBy<IndexedNode> { if (it.packageName == liveSnap.foregroundPackage && it.windowType == "application") 0 else 1 }
                    .thenBy { it.id }
            )
            val hasIndex = params.has("index") && !params.isNull("index")
            if (matches.size > 1 && !hasIndex) {
                val arr = JSONArray()
                for (m in matches) arr.put(m.toJson())
                return TargetResolution(
                    null,
                    errorJson(
                        "ambiguous",
                        "Text '$textParam' matched ${matches.size} elements; pass 'index' (0..${matches.size - 1}) or a stable 'key'.",
                        "Inspect matches in data.matches.",
                        JSONObject().put("matches", arr)
                    )
                )
            }
            val idx = if (hasIndex) params.optInt("index", 0) else 0
            if (idx < 0 || idx >= matches.size) {
                return TargetResolution(null, errorJson("invalid_params", "index $idx out of range (0..${matches.size - 1})."))
            }
            return TargetResolution(matches[idx], null, fromLiveScreen = true)
        }

        // 3. Resolve by positional node_id
        if (!params.has("node_id") || params.isNull("node_id")) {
            val expected = if (allowTextSelector) "'key', 'text', or 'node_id'" else "'key' or 'node_id'"
            return TargetResolution(
                null,
                errorJson("invalid_params", "Provide $expected to target an element.")
            )
        }
        val nodeId = params.optInt("node_id", -1)
        val target = lastNodes[nodeId]
            ?: return TargetResolution(
                null,
                errorJson(
                    "node_gone",
                    "Node $nodeId not found in latest tree snapshot (tree_generation=$curGen).",
                    "Call GET /api/screen or pass a stable 'key' or 'text'.",
                    JSONObject().put("current_tree_generation", curGen)
                )
            )
        return TargetResolution(target, null, fromLiveScreen = false)
    }

    // =========================================================================
    // G1 & G2: Click (by key, text, or node_id) + Tap with optional fast mode (3.10)
    // =========================================================================
    private fun cmdClick(params: JSONObject): JSONObject {
        val (checkedGen, genErr) = checkTreeGeneration(params)
        if (genErr != null) return genErr

        val longClick = params.optBoolean("long_click", false)
        val isFast = params.optBoolean("fast", false) || !params.optBoolean("verify", true)
        val explicitWindowId = if (params.has("window_id") && !params.isNull("window_id")) {
            params.optInt("window_id")
        } else {
            null
        }
        val resolved = resolveTargetNode(params, allowTextSelector = true)
        if (resolved.error != null || resolved.node == null) return resolved.error!!
        val target = resolved.node

        val beforeSnap = if (isFast) null else captureSnapshot(bumpGeneration = false)
        val beforeVer = screenVersion.get()

        val liveNode = AccessibilityTreeParser.findMatchingNodeAcrossWindows(
            windows, rootInActiveWindow, target, explicitWindowId
        )
        if (liveNode != null) {
            try {
                val action = if (longClick) {
                    AccessibilityNodeInfo.ACTION_LONG_CLICK
                } else {
                    AccessibilityNodeInfo.ACTION_CLICK
                }
                var cur: AccessibilityNodeInfo? = liveNode
                var clicked = false
                var hops = 0
                while (cur != null && hops < 5) {
                    if (cur.isClickable || longClick) {
                        if (cur.performAction(action)) {
                            clicked = true
                            break
                        }
                    }
                    val parent = cur.parent
                    if (cur !== liveNode) cur.recycle()
                    cur = parent
                    hops++
                }
                if (cur != null && cur !== liveNode) cur.recycle()

                if (clicked) {
                    val data = JSONObject().apply {
                        put("method", "accessibility_action")
                        put("node_id", target.id)
                        put("key", target.key)
                        put("window_id", explicitWindowId ?: target.windowId)
                        if (resolved.keyRebound) put("key_rebound", true)
                    }
                    if (isFast) {
                        data.put("injected", true)
                        data.put("delivered", true)
                        data.put("fast", true)
                        data.put("fallback_used", false)
                        data.put("screen_version", screenVersion.get())
                    } else {
                        attachDeliveryVerdict(data, beforeSnap!!, beforeVer, usedGestureOnly = false, fallbackUsed = false)
                    }
                    attachGenerationMeta(data, checkedGen)
                    attachOptionalThumbnail(params, data)
                    return okJson(data)
                }
            } finally {
                liveNode.recycle()
            }
        } else if (!resolved.fromLiveScreen) {
            // Positional node_id no longer matches any live node on screen — NEVER tap stale coordinates!
            val curGen = treeGeneration.get()
            return errorJson(
                "node_gone",
                "Node ${target.id} (${target.key}) is no longer present at its expected position on screen.",
                "Re-read GET /api/screen or target by stable 'key' or 'text'.",
                JSONObject().put("current_tree_generation", curGen)
            )
        }

        // Fallback to coordinate gesture tap ONLY when live node existed or target came from current live screen
        val ok = performTapGesture(target.cx.toFloat(), target.cy.toFloat(), if (longClick) 650L else 80L)
        return if (ok) {
            val data = JSONObject().apply {
                put("method", "gesture_fallback")
                put("node_id", target.id)
                put("key", target.key)
                put("x", target.cx)
                put("y", target.cy)
                if (resolved.keyRebound) put("key_rebound", true)
            }
            if (isFast) {
                data.put("injected", true)
                data.put("delivered", true)
                data.put("fast", true)
                data.put("fallback_used", true)
                data.put("screen_version", screenVersion.get())
            } else {
                attachDeliveryVerdict(
                    data, beforeSnap!!, beforeVer,
                    usedGestureOnly = true, fallbackUsed = true,
                    tapX = target.cx, tapY = target.cy
                )
            }
            attachGenerationMeta(data, checkedGen)
            attachOptionalThumbnail(params, data)
            okJson(data)
        } else {
            errorJson("blocked", "Failed to click node ${target.id} (${target.key}).", extra = JSONObject().put("injected", false).put("delivered", false))
        }
    }

    private fun cmdTap(params: JSONObject): JSONObject {
        val (checkedGen, genErr) = checkTreeGeneration(params)
        if (genErr != null) return genErr

        val rawX = params.optDouble("x", -1.0)
        val rawY = params.optDouble("y", -1.0)
        val coordSpace = params.optString("coord_space", "raw")
        val longClick = params.optBoolean("long_click", false)
        val isFast = params.optBoolean("fast", false) || !params.optBoolean("verify", true)
        val (screenW, screenH) = getScreenSize()
        val resolved = CoordinateMapper.resolveTapCoordinates(
            rawX = rawX,
            rawY = rawY,
            coordSpace = coordSpace,
            screenW = screenW,
            screenH = screenH,
            lastShot = lastScreenshotMeta
        ) ?: return errorJson("invalid_params", "Invalid coordinates ($rawX, $rawY).")

        val x = resolved.x
        val y = resolved.y

        val beforeSnap = if (isFast) null else captureSnapshot(bumpGeneration = false)
        val beforeVer = screenVersion.get()
        val ok = performTapGesture(x, y, if (longClick) 650L else 100L)
        return if (ok) {
            val data = JSONObject().apply {
                put("x", x.toInt())
                put("y", y.toInt())
                put("coord_space", resolved.usedCoordSpace)
                put("screen_width", screenW)
                put("screen_height", screenH)
                put("long_click", longClick)
            }
            if (isFast) {
                data.put("injected", true)
                data.put("delivered", true)
                data.put("fast", true)
                data.put("fallback_used", false)
                data.put("screen_version", screenVersion.get())
            } else {
                attachDeliveryVerdict(
                    data, beforeSnap!!, beforeVer,
                    usedGestureOnly = true, fallbackUsed = false,
                    tapX = x.toInt(), tapY = y.toInt()
                )
            }
            attachGenerationMeta(data, checkedGen)
            attachOptionalThumbnail(params, data, markerX = x.toInt(), markerY = y.toInt())
            okJson(data)
        } else {
            errorJson("blocked", "Tap gesture failed.", extra = JSONObject().put("injected", false).put("delivered", false))
        }
    }

    // =========================================================================
    // G4: Text Fidelity (Verified ACTION_SET_TEXT -> Clipboard + PASTE -> IME key nodes -> Error)
    // =========================================================================
    private fun setClipboardSync(text: String): Boolean {
        val latch = CountDownLatch(1)
        var ok = false
        mainHandler.post {
            try {
                val cm = getSystemService(Context.CLIPBOARD_SERVICE) as ClipboardManager
                cm.setPrimaryClip(ClipData.newPlainText("Custroll", text))
                ok = true
            } catch (_: Exception) {
                ok = false
            } finally {
                latch.countDown()
            }
        }
        latch.await(3, TimeUnit.SECONDS)
        return ok
    }

    private fun clearClipboardSync(): Boolean {
        val latch = CountDownLatch(1)
        var ok = false
        mainHandler.post {
            try {
                val cm = getSystemService(Context.CLIPBOARD_SERVICE) as ClipboardManager
                if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.P) {
                    cm.clearPrimaryClip()
                } else {
                    cm.setPrimaryClip(ClipData.newPlainText("", ""))
                }
                ok = true
            } catch (_: Exception) {
                ok = false
            } finally {
                latch.countDown()
            }
        }
        latch.await(3, TimeUnit.SECONDS)
        return ok
    }

    private fun getClipboardSync(): Pair<String?, Boolean> {
        val latch = CountDownLatch(1)
        val ref = AtomicReference<Pair<String?, Boolean>>(Pair(null, false))
        mainHandler.post {
            try {
                val cm = getSystemService(Context.CLIPBOARD_SERVICE) as ClipboardManager
                if (!cm.hasPrimaryClip()) {
                    ref.set(Pair(null, false))
                } else {
                    val clip = cm.primaryClip
                    if (clip == null || clip.itemCount == 0) {
                        ref.set(Pair(null, false))
                    } else {
                        val txt = clip.getItemAt(0).coerceToText(this)?.toString() ?: ""
                        ref.set(Pair(txt, true))
                    }
                }
            } catch (_: Exception) {
                ref.set(Pair(null, false))
            } finally {
                latch.countDown()
            }
        }
        latch.await(3, TimeUnit.SECONDS)
        return ref.get()
    }

    private fun cmdClipboardSet(params: JSONObject): JSONObject {
        if (params.optBoolean("clear", false)) {
            return cmdClipboardClear()
        }
        val text = params.optString("text", "")
        val ok = setClipboardSync(text)
        return if (ok) {
            okJson(JSONObject().apply { put("clipboard_set", true); put("length", text.length) })
        } else {
            errorJson("clipboard_error", "Failed to write clipboard.")
        }
    }

    private fun cmdClipboardClear(): JSONObject {
        val ok = clearClipboardSync()
        return if (ok) {
            okJson(JSONObject().apply { put("clipboard_cleared", true) })
        } else {
            errorJson("clipboard_error", "Failed to clear clipboard.")
        }
    }

    private fun cmdClipboardGet(): JSONObject {
        val (text, readable) = getClipboardSync()
        if (!readable || text == null) {
            return errorJson(
                "clipboard_restricted",
                "Clipboard read returned null/empty because Android restricts background clipboard reads when Custroll is not focused.",
                "Use POST /api/clipboard to write, or read from the focused app."
            )
        }
        return okJson(JSONObject().apply { put("text", text); put("length", text.length) })
    }

    private fun cmdPaste(params: JSONObject): JSONObject {
        val (checkedGen, genErr) = checkTreeGeneration(params)
        if (genErr != null) return genErr

        val isFast = params.optBoolean("fast", false) || !params.optBoolean("verify", true)
        val hasExplicitTarget = params.optString("key", "").isNotEmpty() ||
            (params.has("node_id") && !params.isNull("node_id"))

        val beforeSnap = if (isFast) null else captureSnapshot(bumpGeneration = false)
        val beforeVer = screenVersion.get()

        var targetNode: AccessibilityNodeInfo? = null
        if (hasExplicitTarget) {
            val resolved = resolveTargetNode(params, allowTextSelector = false)
            if (resolved.error != null || resolved.node == null) return resolved.error!!
            targetNode = AccessibilityTreeParser.findMatchingNodeAcrossWindows(
                windows, rootInActiveWindow, resolved.node
            )
            if (targetNode == null) {
                val curGen = treeGeneration.get()
                return errorJson(
                    "node_gone",
                    "Target node ${resolved.node.id} (${resolved.node.key}) is no longer present for paste.",
                    "Re-read GET /api/screen and retry.",
                    JSONObject().put("current_tree_generation", curGen)
                )
            }
        } else {
            targetNode = AccessibilityTreeParser.findFocusedInputAcrossWindows(windows, rootInActiveWindow)
            if (targetNode == null) {
                targetNode = rootInActiveWindow?.let { AccessibilityNodeInfo.obtain(it) }
            }
        }
        if (targetNode == null) {
            return errorJson("no_window", "No target or focused node available for paste.")
        }

        try {
            val pasted = targetNode.performAction(AccessibilityNodeInfo.ACTION_PASTE)
            if (pasted) {
                val data = JSONObject().apply { put("pasted", true); put("method", "action_paste") }
                if (isFast) {
                    data.put("injected", true)
                    data.put("delivered", true)
                    data.put("fast", true)
                    data.put("fallback_used", false)
                    data.put("screen_version", screenVersion.get())
                } else {
                    attachDeliveryVerdict(data, beforeSnap!!, beforeVer, usedGestureOnly = false)
                }
                attachGenerationMeta(data, checkedGen)
                attachOptionalThumbnail(params, data)
                return okJson(data)
            }
            return errorJson(
                "input_rejected",
                "ACTION_PASTE was rejected by target view.",
                "Use POST /api/type (which falls back to IME key nodes) or long-press Paste.",
                JSONObject().apply {
                    put("focused_package", targetNode.packageName?.toString() ?: beforeSnap?.foregroundPackage ?: "unknown")
                    put("focused_class", targetNode.className?.toString() ?: "unknown")
                }
            )
        } finally {
            targetNode.recycle()
        }
    }

    private fun cmdType(params: JSONObject): JSONObject {
        val (checkedGen, genErr) = checkTreeGeneration(params)
        if (genErr != null) return genErr

        val text = params.optString("text", "")
        val clearFirst = params.optBoolean("clear_first", true)
        val submit = params.optBoolean("submit", false)
        val clearClipboardAfter = params.optBoolean("clear_clipboard", false)
        val isFast = params.optBoolean("fast", false) || !params.optBoolean("verify", true)
        val hasExplicitTarget = params.optString("key", "").isNotEmpty() ||
            (params.has("node_id") && !params.isNull("node_id"))

        val beforeSnap = if (isFast) null else captureSnapshot(bumpGeneration = false)
        val beforeVer = screenVersion.get()

        var targetNode: AccessibilityNodeInfo? = null
        if (hasExplicitTarget) {
            val resolved = resolveTargetNode(params, allowTextSelector = false)
            if (resolved.error != null || resolved.node == null) return resolved.error!!
            val indexed = resolved.node
            targetNode = AccessibilityTreeParser.findMatchingNodeAcrossWindows(
                windows, rootInActiveWindow, indexed
            )
            if (targetNode == null) {
                if (!resolved.fromLiveScreen) {
                    val curGen = treeGeneration.get()
                    return errorJson(
                        "node_gone",
                        "Node ${indexed.id} (${indexed.key}) is no longer present at its expected position on screen.",
                        "Re-read GET /api/screen or target by stable 'key'.",
                        JSONObject().put("current_tree_generation", curGen)
                    )
                }
                performTapGesture(indexed.cx.toFloat(), indexed.cy.toFloat(), 80L)
                Thread.sleep(250)
                targetNode = AccessibilityTreeParser.findFocusedInputAcrossWindows(windows, rootInActiveWindow)
            }
        } else {
            targetNode = AccessibilityTreeParser.findFocusedInputAcrossWindows(windows, rootInActiveWindow)
        }

        if (targetNode == null) {
            targetNode = rootInActiveWindow?.let { AccessibilityNodeInfo.obtain(it) }
        }

        if (targetNode == null) {
            return errorJson(
                "no_window",
                "No editable or focusable input surface found.",
                "Tap or focus an input field first.",
                JSONObject().apply { put("foreground_package", beforeSnap?.foregroundPackage ?: "unknown") }
            )
        }

        try {
            val focusedPkg = targetNode.packageName?.toString() ?: beforeSnap?.foregroundPackage ?: "unknown"
            val focusedCls = targetNode.className?.toString() ?: "unknown"
            targetNode.performAction(AccessibilityNodeInfo.ACTION_FOCUS)

            // Strategy 1: ACTION_SET_TEXT with STRICT read-back, hint detection (3.2), and masked field handling (3.3)
            if (targetNode.isEditable) {
                val (existing, _) = AccessibilityTreeParser.readRealText(targetNode)
                val finalText = if (clearFirst) text else (existing + text)
                val args = Bundle().apply {
                    putCharSequence(AccessibilityNodeInfo.ACTION_ARGUMENT_SET_TEXT_CHARSEQUENCE, finalText)
                }
                val ok = targetNode.performAction(AccessibilityNodeInfo.ACTION_SET_TEXT, args)
                if (ok) {
                    Thread.sleep(if (isFast) 40L else 120L)
                    targetNode.refresh()
                    val (actualAfter, showingHint) = AccessibilityTreeParser.readRealText(targetNode)
                    val isMasked = targetNode.isPassword

                    val passed = when {
                        finalText.isEmpty() -> actualAfter.isEmpty()
                        isMasked -> TreeGuard.verifyMaskedLength(finalText, actualAfter, showingHint, allowAppend = false)
                        else -> !showingHint && (actualAfter == finalText || actualAfter.contains(text))
                    }

                    if (passed) {
                        if (submit && Build.VERSION.SDK_INT >= Build.VERSION_CODES.R) {
                            targetNode.performAction(AccessibilityNodeInfo.AccessibilityAction.ACTION_IME_ENTER.id)
                        }
                        val data = JSONObject().apply {
                            put("method", "ACTION_SET_TEXT")
                            put("typed", finalText)
                            put("text_after", actualAfter)
                            put("is_empty", actualAfter.isEmpty())
                            put("showing_hint", showingHint)
                            if (isMasked && finalText.isNotEmpty()) {
                                // 3.3: Never overstate verified:true on masked password dots!
                                put("verified", false)
                                put("verification", "length_only")
                                put("length_matched", actualAfter.length == finalText.length)
                            } else {
                                put("verified", true)
                                put("verification", "exact")
                            }
                            put("submit", submit)
                        }
                        if (isFast) {
                            data.put("injected", true)
                            data.put("delivered", true)
                            data.put("fast", true)
                            data.put("fallback_used", false)
                            data.put("screen_version", screenVersion.get())
                        } else {
                            attachDeliveryVerdict(data, beforeSnap!!, beforeVer, usedGestureOnly = false, fallbackUsed = false)
                        }
                        attachGenerationMeta(data, checkedGen)
                        attachOptionalThumbnail(params, data)
                        return okJson(data)
                    }
                }
            }

            // Strategy 2: Clipboard write + (optional select-all when clearFirst) + ACTION_PASTE
            if (setClipboardSync(text)) {
                if (clearFirst && targetNode.isEditable) {
                    val (existingBeforePaste, _) = AccessibilityTreeParser.readRealText(targetNode)
                    if (existingBeforePaste.isNotEmpty()) {
                        val selArgs = Bundle().apply {
                            putInt(AccessibilityNodeInfo.ACTION_ARGUMENT_SELECTION_START_INT, 0)
                            putInt(AccessibilityNodeInfo.ACTION_ARGUMENT_SELECTION_END_INT, existingBeforePaste.length)
                        }
                        targetNode.performAction(AccessibilityNodeInfo.ACTION_SET_SELECTION, selArgs)
                    }
                }
                val pasted = targetNode.performAction(AccessibilityNodeInfo.ACTION_PASTE)
                if (pasted) {
                    Thread.sleep(if (isFast) 40L else 120L)
                    targetNode.refresh()
                    val isMasked = targetNode.isPassword
                    val pairAfter = if (targetNode.isEditable) AccessibilityTreeParser.readRealText(targetNode) else null
                    val actualAfter = pairAfter?.first
                    val showingHint = pairAfter?.second ?: false
                    val maskedMatched = isMasked && TreeGuard.verifyMaskedLength(text, actualAfter, showingHint, allowAppend = true)
                    val exactVerified = !isMasked && actualAfter != null && !showingHint &&
                        (text.isEmpty() && actualAfter.isEmpty() || (text.isNotEmpty() && actualAfter.contains(text)))
                    if (clearClipboardAfter) clearClipboardSync()
                    if (exactVerified || maskedMatched || !targetNode.isEditable) {
                        if (submit && Build.VERSION.SDK_INT >= Build.VERSION_CODES.R) {
                            targetNode.performAction(AccessibilityNodeInfo.AccessibilityAction.ACTION_IME_ENTER.id)
                        }
                        val data = JSONObject().apply {
                            put("method", "clipboard_paste")
                            put("typed", text)
                            put("text_after", actualAfter ?: JSONObject.NULL)
                            if (pairAfter != null) {
                                put("is_empty", actualAfter!!.isEmpty())
                                put("showing_hint", showingHint)
                            }
                            if (isMasked && text.isNotEmpty()) {
                                put("verified", false)
                                put("verification", "length_only")
                                put("length_matched", actualAfter != null && actualAfter.length >= text.length)
                            } else {
                                put("verified", exactVerified)
                                put("verification", if (exactVerified) "exact" else "unverified")
                            }
                            put("submit", submit)
                        }
                        if (isFast) {
                            data.put("injected", true)
                            data.put("delivered", true)
                            data.put("fast", true)
                            data.put("fallback_used", true)
                            data.put("screen_version", screenVersion.get())
                        } else {
                            attachDeliveryVerdict(data, beforeSnap!!, beforeVer, usedGestureOnly = false, fallbackUsed = true)
                        }
                        attachGenerationMeta(data, checkedGen)
                        attachOptionalThumbnail(params, data)
                        return okJson(data)
                    }
                }
            }

            // Strategy 3: Automatic IME key-node clicking
            val imeResult = typeViaImeKeyNodes(text, submit)
            if (clearClipboardAfter) clearClipboardSync()
            if (imeResult.first) {
                Thread.sleep(if (isFast) 40L else 120L)
                targetNode.refresh()
                val isMasked = targetNode.isPassword
                val pairAfter = if (targetNode.isEditable) AccessibilityTreeParser.readRealText(targetNode) else null
                val actualAfter = pairAfter?.first
                val showingHint = pairAfter?.second ?: false
                val exactVerified = !isMasked && actualAfter != null && !showingHint &&
                    (text.isEmpty() && actualAfter.isEmpty() || (text.isNotEmpty() && actualAfter.contains(text)))
                val data = JSONObject().apply {
                    put("method", "ime_key_nodes")
                    put("typed", text)
                    put("chars_typed", imeResult.second)
                    put("text_after", actualAfter ?: JSONObject.NULL)
                    if (pairAfter != null) {
                        put("is_empty", actualAfter!!.isEmpty())
                        put("showing_hint", showingHint)
                    }
                    if (isMasked && text.isNotEmpty()) {
                        put("verified", false)
                        put("verification", "length_only")
                        put("length_matched", actualAfter != null && actualAfter.length >= text.length)
                    } else {
                        put("verified", exactVerified)
                        put("verification", if (exactVerified) "exact" else "unverified")
                    }
                    put("submit", submit)
                }
                if (isFast) {
                    data.put("injected", true)
                    data.put("delivered", true)
                    data.put("fast", true)
                    data.put("fallback_used", true)
                    data.put("screen_version", screenVersion.get())
                } else {
                    attachDeliveryVerdict(data, beforeSnap!!, beforeVer, usedGestureOnly = false, fallbackUsed = true)
                }
                attachGenerationMeta(data, checkedGen)
                attachOptionalThumbnail(params, data)
                return okJson(data)
            }

            return errorJson(
                "input_rejected",
                "Target surface rejected ACTION_SET_TEXT, ACTION_PASTE, and IME key-node fallback (${imeResult.third}).",
                "Focus the input field (tap it so the keyboard opens) and retry, or paste from clipboard.",
                JSONObject().apply {
                    put("focused_package", focusedPkg)
                    put("focused_class", focusedCls)
                    put("clipboard_populated", !clearClipboardAfter)
                    put("chars_typed", imeResult.second)
                    put("delivered", false)
                    put("verified", false)
                    put("verification", "failed")
                }
            )
        } finally {
            targetNode.recycle()
        }
    }

    private fun typeViaImeKeyNodes(text: String, submit: Boolean): Triple<Boolean, Int, String> {
        if (text.isEmpty() && !submit) {
            return Triple(false, 0, "empty_text")
        }
        var imeNodes = captureSnapshot().nodes.filter { it.windowType == "input_method" && it.clickable }
        if (imeNodes.isEmpty()) {
            return Triple(false, 0, "no_visible_ime_keyboard")
        }

        fun refreshIme() {
            imeNodes = captureSnapshot().nodes.filter { it.windowType == "input_method" && it.clickable }
        }

        fun findImeNode(candidates: List<String>, exactCase: Boolean = false): IndexedNode? {
            return imeNodes.firstOrNull { n ->
                candidates.any { c ->
                    if (exactCase) n.text == c || n.desc == c
                    else n.text.equals(c, ignoreCase = true) || n.desc.equals(c, ignoreCase = true)
                }
            }
        }

        fun clickImeNode(node: IndexedNode): Boolean {
            val live = AccessibilityTreeParser.findMatchingNodeAcrossWindows(windows, rootInActiveWindow, node, node.windowId)
            if (live != null) {
                try {
                    if (live.performAction(AccessibilityNodeInfo.ACTION_CLICK)) return true
                } finally {
                    live.recycle()
                }
            }
            return performTapGesture(node.cx.toFloat(), node.cy.toFloat(), 50L)
        }

        fun trySwitchKeyboardPage(targetChar: Char): IndexedNode? {
            val pageSwitchers = if (targetChar.isLetter()) {
                listOf("ABC", "Letters", "Alphabetic")
            } else {
                listOf("!#1", "?123", "123", "SYM", "Symbols")
            }
            val switcher = findImeNode(pageSwitchers) ?: return null
            if (!clickImeNode(switcher)) return null
            Thread.sleep(90)
            refreshIme()
            return findImeNode(listOf(targetChar.toString()), exactCase = true)
                ?: findImeNode(listOf(targetChar.toString()), exactCase = false)
        }

        var typedCount = 0
        for (ch in text) {
            val clicked = when {
                ch == ' ' -> {
                    val spaceNode = findImeNode(listOf("Space", "Spacebar", "English", " "))
                    spaceNode != null && clickImeNode(spaceNode)
                }
                ch == '\n' -> {
                    val enterNode = findImeNode(listOf("Enter", "Return", "Done", "Go", "Send", "Search", "Next"))
                    enterNode != null && clickImeNode(enterNode)
                }
                ch.isUpperCase() -> {
                    var keyNode = findImeNode(listOf(ch.toString()), exactCase = true)
                        ?: findImeNode(listOf(ch.lowercaseChar().toString()), exactCase = false)
                    if (keyNode == null) keyNode = trySwitchKeyboardPage(ch)
                    if (keyNode != null) {
                        val shiftNode = findImeNode(listOf("Shift", "Capital", "Caps"))
                        if (shiftNode != null) {
                            clickImeNode(shiftNode)
                            Thread.sleep(50)
                        }
                        clickImeNode(keyNode)
                    } else {
                        false
                    }
                }
                else -> {
                    var keyNode = findImeNode(listOf(ch.toString()), exactCase = true)
                        ?: findImeNode(listOf(ch.toString()), exactCase = false)
                    if (keyNode == null) keyNode = trySwitchKeyboardPage(ch)
                    keyNode != null && clickImeNode(keyNode)
                }
            }
            if (!clicked) {
                return Triple(false, typedCount, "unmapped_key_'$ch'")
            }
            typedCount++
            Thread.sleep(35)
        }

        if (submit) {
            val enterNode = findImeNode(listOf("Enter", "Return", "Done", "Go", "Send", "Search"))
            if (enterNode != null) {
                clickImeNode(enterNode)
                Thread.sleep(50)
            }
        }
        return Triple(true, typedCount, "")
    }

    // =========================================================================
    // Priority 5: Open File by Path (ACTION_VIEW with normal human confirmation)
    // =========================================================================
    private fun cmdOpenFile(params: JSONObject): JSONObject {
        val rawPath = params.optString("path", "").trim()
        if (rawPath.isEmpty()) {
            return errorJson("invalid_params", "'path' is required (e.g. 'Download/Custroll/app.apk').")
        }
        val fileName = rawPath.substringAfterLast("/")
        val ext = fileName.substringAfterLast(".", "").lowercase()
        val mimeType = params.optString("mime_type", "").trim().ifEmpty {
            when (ext) {
                "apk" -> "application/vnd.android.package-archive"
                "pdf" -> "application/pdf"
                "jpg", "jpeg" -> "image/jpeg"
                "png" -> "image/png"
                "mp4" -> "video/mp4"
                "txt", "log" -> "text/plain"
                else -> MimeTypeMap.getSingleton().getMimeTypeFromExtension(ext) ?: "*/*"
            }
        }

        // Look up content:// URI in MediaStore.Downloads (Android 11+ scoped-storage native!)
        var contentUri: Uri? = null
        val projection = arrayOf(MediaStore.Downloads._ID, MediaStore.Downloads.DISPLAY_NAME, MediaStore.Downloads.RELATIVE_PATH)
        val selection = "${MediaStore.Downloads.DISPLAY_NAME} = ?"
        val selectionArgs = arrayOf(fileName)
        val sortOrder = "${MediaStore.Downloads.DATE_ADDED} DESC"

        contentResolver.query(
            MediaStore.Downloads.EXTERNAL_CONTENT_URI,
            projection,
            selection,
            selectionArgs,
            sortOrder
        )?.use { cursor ->
            if (cursor.moveToFirst()) {
                val idCol = cursor.getColumnIndexOrThrow(MediaStore.Downloads._ID)
                val id = cursor.getLong(idCol)
                contentUri = ContentUris.withAppendedId(MediaStore.Downloads.EXTERNAL_CONTENT_URI, id)
            }
        }

        if (contentUri == null) {
            return errorJson(
                "not_found",
                "File '$fileName' not found in Downloads.",
                "Upload the file first via POST /api/files/upload (which saves to Downloads/Custroll/$fileName)."
            )
        }

        val beforeSnap = captureSnapshot(bumpGeneration = false)
        val beforeVer = screenVersion.get()
        val viewIntent = Intent(Intent.ACTION_VIEW).apply {
            setDataAndType(contentUri, mimeType)
            addFlags(Intent.FLAG_GRANT_READ_URI_PERMISSION or Intent.FLAG_ACTIVITY_NEW_TASK)
        }

        // 3.4: Check if any activity can handle this intent before firing
        val handlers = packageManager.queryIntentActivities(viewIntent, PackageManager.MATCH_DEFAULT_ONLY)
        if (handlers.isEmpty()) {
            return errorJson(
                "no_handler",
                "No app on this device can handle MIME type '$mimeType' for '$fileName'.",
                "Install a viewer app or pass a specific 'mime_type'."
            )
        }

        // 3.5: For APKs, target the system package installer directly to skip vendor resolver choosers
        // (still presents the normal human Install confirmation dialog!)
        var targetedPackage = ""
        if (mimeType == "application/vnd.android.package-archive") {
            val preferredInstallers = listOf(
                "com.google.android.packageinstaller",
                "com.android.packageinstaller",
                "com.samsung.android.packageinstaller"
            )
            val installerMatch = preferredInstallers.firstNotNullOfOrNull { pref ->
                handlers.firstOrNull { it.activityInfo.packageName == pref }
            }
            if (installerMatch != null) {
                targetedPackage = installerMatch.activityInfo.packageName
                viewIntent.setPackage(targetedPackage)
            }
        }

        try {
            startActivity(viewIntent)
        } catch (e: Exception) {
            return errorJson("no_handler", "Failed to launch handler for '$fileName': ${e.message}")
        }

        val data = JSONObject().apply {
            put("filename", fileName)
            put("uri", contentUri.toString())
            put("mime_type", mimeType)
            if (targetedPackage.isNotEmpty()) put("target_package", targetedPackage)
        }
        attachDeliveryVerdict(data, beforeSnap, beforeVer, usedGestureOnly = false, settleMs = 450L)
        // 3.4: Honest opened/handled verdict — never say opened:true when nothing changed!
        val handled = data.optBoolean("app_changed", false) || data.optBoolean("screen_changed", false)
        data.put("handled", handled)
        data.put("opened", handled)
        return okJson(data)
    }

    // =========================================================================
    // Priority 6: scroll_until (stops on target found OR end of list!)
    // =========================================================================
    private fun cmdScrollUntil(params: JSONObject): JSONObject {
        val targetText = AccessibilityTreeParser.cleanText(params.optString("text", ""))
        val targetKey = params.optString("key", "").trim()
        val direction = params.optString("direction", "down").lowercase()
        val maxScrolls = params.optInt("max_scrolls", 10).coerceIn(1, 30)
        if (targetText.isEmpty() && targetKey.isEmpty()) {
            return errorJson("invalid_params", "Provide 'text' or 'key' to scroll_until.")
        }

        val (w, h) = getScreenSize()
        var scrollsPerformed = 0
        var reachedEnd = false

        for (step in 0..maxScrolls) {
            val snap = captureSnapshot(bumpGeneration = true)
            val match = snap.nodes.firstOrNull { n ->
                (targetKey.isNotEmpty() && n.key == targetKey) ||
                    (targetText.isNotEmpty() && (
                        n.text.contains(targetText, ignoreCase = true) ||
                            n.desc.contains(targetText, ignoreCase = true)
                        ))
            }
            if (match != null) {
                return okJson(JSONObject().apply {
                    put("found", true)
                    put("scrolls_performed", scrollsPerformed)
                    put("reached_end", false)
                    put("tree_generation", treeGeneration.get())
                    put("screen_hash", snap.screenHash)
                    put("match", match.toJson())
                })
            }
            if (step == maxScrolls) break

            val prevHash = snap.screenHash
            val p = if (direction == "up") {
                Path().apply { moveTo(w * 0.5f, h * 0.30f); lineTo(w * 0.5f, h * 0.76f) }
            } else {
                Path().apply { moveTo(w * 0.5f, h * 0.76f); lineTo(w * 0.5f, h * 0.28f) }
            }
            dispatchStroke(p, 320L)
            scrollsPerformed++
            Thread.sleep(350)

            val afterHash = captureSnapshot(bumpGeneration = false).screenHash
            if (afterHash == prevHash) {
                reachedEnd = true
                break
            }
        }

        val finalSnap = captureSnapshot(bumpGeneration = true)
        return okJson(JSONObject().apply {
            put("found", false)
            put("scrolls_performed", scrollsPerformed)
            put("reached_end", reachedEnd)
            put("tree_generation", treeGeneration.get())
            put("screen_hash", finalSnap.screenHash)
        })
    }

    // =========================================================================
    // G6: Recoverability (key, reset, force_stop) & Navigation Actions
    // =========================================================================
    private fun cmdKey(params: JSONObject): JSONObject {
        val (checkedGen, genErr) = checkTreeGeneration(params)
        if (genErr != null) return genErr

        val isFast = params.optBoolean("fast", false) || !params.optBoolean("verify", true)
        val rawKeys = mutableListOf<String>()
        val keysArr = params.optJSONArray("keys")
        if (keysArr != null) {
            for (i in 0 until keysArr.length()) {
                rawKeys.add(keysArr.optString(i, ""))
            }
        } else {
            rawKeys.add(params.optString("key", ""))
        }
        val keysList = TreeGuard.normalizeKeys(rawKeys)
        if (keysList.isEmpty()) return errorJson("invalid_params", "Provide 'key' or 'keys'.")

        val beforeSnap = captureSnapshot(bumpGeneration = false)
        val beforeVer = screenVersion.get()

        if (keysList.size == 1) {
            val k = keysList[0]
            val ok = when (k) {
                "BACK" -> performGlobalAction(GLOBAL_ACTION_BACK)
                "HOME" -> performGlobalAction(GLOBAL_ACTION_HOME)
                "RECENTS" -> performGlobalAction(GLOBAL_ACTION_RECENTS)
                "ENTER", "RETURN" -> {
                    val focused = AccessibilityTreeParser.findFocusedInputAcrossWindows(windows, rootInActiveWindow)
                    var sent = false
                    if (focused != null) {
                        try {
                            if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.R) {
                                sent = focused.performAction(AccessibilityNodeInfo.AccessibilityAction.ACTION_IME_ENTER.id)
                            }
                        } finally {
                            focused.recycle()
                        }
                    }
                    if (!sent) {
                        sent = clickMatchingLabelInCurrentSnap(beforeSnap, listOf("ENTER", "Return", "Send", "Search", "Go"))
                    }
                    sent
                }
                "ESC", "TAB", "CTRL", "ALT", "UP", "DOWN", "LEFT", "RIGHT" -> {
                    clickMatchingLabelInCurrentSnap(beforeSnap, listOf(k))
                }
                else -> return errorJson("invalid_params", "Unsupported key: $k")
            }
            return if (ok) {
                val data = JSONObject().apply { put("key", k) }
                if (isFast) {
                    data.put("injected", true)
                    data.put("delivered", true)
                    data.put("fast", true)
                    data.put("fallback_used", false)
                    data.put("screen_version", screenVersion.get())
                } else {
                    attachDeliveryVerdict(data, beforeSnap, beforeVer, usedGestureOnly = false)
                }
                attachGenerationMeta(data, checkedGen)
                okJson(data)
            } else {
                errorJson("input_rejected", "Key '$k' could not be delivered on current screen (${beforeSnap.foregroundPackage}).")
            }
        }

        if (keysList.size == 2 && keysList[0] == "CTRL") {
            val second = keysList[1]
            val ctrlClicked = clickMatchingLabelInCurrentSnap(beforeSnap, listOf("CTRL"))
            if (ctrlClicked) {
                Thread.sleep(120)
                val afterCtrlSnap = captureSnapshot()
                val secondClicked = clickMatchingLabelInCurrentSnap(afterCtrlSnap, listOf(second, second.lowercase()))
                if (secondClicked) {
                    val data = JSONObject().apply {
                        put("keys", JSONArray(keysList))
                        put("method", "extra_keys_ctrl_combo")
                    }
                    if (isFast) {
                        data.put("delivered", true)
                        data.put("fast", true)
                        data.put("fallback_used", false)
                        data.put("screen_version", screenVersion.get())
                    } else {
                        attachDeliveryVerdict(data, beforeSnap, beforeVer, usedGestureOnly = false)
                    }
                    attachGenerationMeta(data, checkedGen)
                    attachOptionalThumbnail(params, data)
                    return okJson(data)
                }
            }
            return errorJson(
                "input_rejected",
                "Modifier combo ${keysList.joinToString("+")} requires an active CTRL key on screen (e.g. Termux extra-keys bar).",
                "Ensure the terminal extra-keys bar is visible.",
                JSONObject().apply { put("foreground_package", beforeSnap.foregroundPackage); put("delivered", false) }
            )
        }

        return errorJson("invalid_params", "Unsupported key combination: ${keysList.joinToString("+")}")
    }

    private fun clickMatchingLabelInCurrentSnap(snap: ScreenSnapshot, labels: List<String>): Boolean {
        val target = snap.nodes
            .filter { n ->
                labels.any { lbl ->
                    n.text.equals(lbl, ignoreCase = true) || n.desc.equals(lbl, ignoreCase = true)
                }
            }
            .sortedByDescending { it.clickable }
            .firstOrNull() ?: return false
        val live = AccessibilityTreeParser.findMatchingNodeAcrossWindows(windows, rootInActiveWindow, target)
        if (live != null) {
            try {
                if (live.performAction(AccessibilityNodeInfo.ACTION_CLICK)) return true
            } finally {
                live.recycle()
            }
        }
        return performTapGesture(target.cx.toFloat(), target.cy.toFloat(), 80L)
    }

    private fun cmdReset(): JSONObject {
        val beforeSnap = captureSnapshot(bumpGeneration = false)
        val beforeVer = screenVersion.get()
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.S) {
            performGlobalAction(GLOBAL_ACTION_DISMISS_NOTIFICATION_SHADE)
            Thread.sleep(150)
        }
        performGlobalAction(GLOBAL_ACTION_HOME)
        Thread.sleep(250)
        val data = JSONObject().apply { put("reset", true) }
        attachDeliveryVerdict(data, beforeSnap, beforeVer, usedGestureOnly = false, settleMs = 150L)
        return okJson(data)
    }

    private fun cmdForceStop(params: JSONObject): JSONObject {
        val pkg = params.optString("package", "").trim()
        if (pkg.isEmpty()) return errorJson("invalid_params", "'package' is required.")
        val openSettings = params.optBoolean("open_settings", false)

        try {
            val am = getSystemService(Context.ACTIVITY_SERVICE) as ActivityManager
            @Suppress("DEPRECATION")
            am.killBackgroundProcesses(pkg)
        } catch (_: Exception) {
        }

        if (openSettings) {
            val intent = Intent(Settings.ACTION_APPLICATION_DETAILS_SETTINGS).apply {
                data = Uri.parse("package:$pkg")
                addFlags(Intent.FLAG_ACTIVITY_NEW_TASK)
            }
            startActivity(intent)
        }

        return okJson(JSONObject().apply {
            put("package", pkg)
            put("background_killed", true)
            put("settings_opened", openSettings)
        })
    }

    private fun cmdSwipe(params: JSONObject): JSONObject {
        val (checkedGen, genErr) = checkTreeGeneration(params)
        if (genErr != null) return genErr

        val sx = params.optDouble("start_x", 0.0).toFloat()
        val sy = params.optDouble("start_y", 0.0).toFloat()
        val ex = params.optDouble("end_x", 0.0).toFloat()
        val ey = params.optDouble("end_y", 0.0).toFloat()
        val duration = params.optLong("duration_ms", 300L).coerceIn(50L, 3000L)

        val beforeSnap = captureSnapshot(bumpGeneration = false)
        val beforeVer = screenVersion.get()
        val path = Path().apply { moveTo(sx, sy); lineTo(ex, ey) }
        val ok = dispatchStroke(path, duration)
        return if (ok) {
            val data = JSONObject().apply { put("swiped", true) }
            attachDeliveryVerdict(data, beforeSnap, beforeVer, usedGestureOnly = true, tapX = sx.toInt(), tapY = sy.toInt())
            attachGenerationMeta(data, checkedGen)
            attachOptionalThumbnail(params, data)
            okJson(data)
        } else {
            errorJson("blocked", "Swipe gesture failed.")
        }
    }

    private fun cmdAction(params: JSONObject): JSONObject {
        val (checkedGen, genErr) = checkTreeGeneration(params)
        if (genErr != null) return genErr

        val action = params.optString("action", "").lowercase()
        val (w, h) = getScreenSize()
        val beforeSnap = captureSnapshot(bumpGeneration = false)
        val beforeVer = screenVersion.get()
        val isGesture = action == "scroll_down" || action == "scroll_up"

        val ok = when (action) {
            "back" -> performGlobalAction(GLOBAL_ACTION_BACK)
            "home" -> performGlobalAction(GLOBAL_ACTION_HOME)
            "recents" -> performGlobalAction(GLOBAL_ACTION_RECENTS)
            "notifications" -> performGlobalAction(GLOBAL_ACTION_NOTIFICATIONS)
            "quick_settings" -> performGlobalAction(GLOBAL_ACTION_QUICK_SETTINGS)
            "scroll_down" -> {
                val p = Path().apply { moveTo(w * 0.5f, h * 0.72f); lineTo(w * 0.5f, h * 0.25f) }
                dispatchStroke(p, 320L)
            }
            "scroll_up" -> {
                val p = Path().apply { moveTo(w * 0.5f, h * 0.28f); lineTo(w * 0.5f, h * 0.75f) }
                dispatchStroke(p, 320L)
            }
            else -> return errorJson("invalid_params", "Unsupported action: $action")
        }
        return if (ok) {
            val data = JSONObject().apply { put("action", action) }
            attachDeliveryVerdict(data, beforeSnap, beforeVer, usedGestureOnly = isGesture)
            attachGenerationMeta(data, checkedGen)
            attachOptionalThumbnail(params, data)
            okJson(data)
        } else {
            errorJson("blocked", "Action '$action' failed.")
        }
    }

    private fun cmdLaunch(params: JSONObject): JSONObject {
        val query = params.optString("package_or_name", "").trim()
        if (query.isEmpty()) return errorJson("invalid_params", "'package_or_name' is required.")

        val beforeSnap = captureSnapshot(bumpGeneration = false)
        val beforeVer = screenVersion.get()
        val pm = packageManager
        var launchIntent: Intent? = pm.getLaunchIntentForPackage(query)
        var resolvedPkg = query

        if (launchIntent == null) {
            val mainIntent = Intent(Intent.ACTION_MAIN, null).apply { addCategory(Intent.CATEGORY_LAUNCHER) }
            val apps = pm.queryIntentActivities(mainIntent, PackageManager.MATCH_ALL)
            val match = apps.firstOrNull { info ->
                val label = info.loadLabel(pm).toString()
                label.equals(query, ignoreCase = true) ||
                    label.contains(query, ignoreCase = true) ||
                    info.activityInfo.packageName.contains(query, ignoreCase = true)
            }
            if (match != null) {
                resolvedPkg = match.activityInfo.packageName
                launchIntent = pm.getLaunchIntentForPackage(resolvedPkg)
            }
        }

        if (launchIntent == null) {
            return errorJson("not_found", "App not found: $query", "Use GET /api/packages?q=... to find installed packages.")
        }
        launchIntent.addFlags(Intent.FLAG_ACTIVITY_NEW_TASK)
        startActivity(launchIntent)
        val data = JSONObject().apply { put("launched", resolvedPkg) }
        attachDeliveryVerdict(data, beforeSnap, beforeVer, usedGestureOnly = false, settleMs = 300L)
        return okJson(data)
    }

    // =========================================================================
    // G5: Batch Sequencing
    // =========================================================================
    private fun cmdBatch(params: JSONObject): JSONObject {
        val (checkedGen, genErr) = checkTreeGeneration(params)
        if (genErr != null) return genErr

        val ops = params.optJSONArray("ops") ?: return errorJson("invalid_params", "'ops' array is required.")
        val stopOnFailure = params.optBoolean("stop_on_failure", true)
        val results = JSONArray()
        var completed = 0
        var allOk = true

        fun forwardCommon(op: JSONObject, target: JSONObject) {
            if (op.has("tree_generation") && !target.has("tree_generation")) {
                target.put("tree_generation", op.get("tree_generation"))
            }
            if (op.has("fast") && !target.has("fast")) target.put("fast", op.getBoolean("fast"))
            if (op.has("verify") && !target.has("verify")) target.put("verify", op.getBoolean("verify"))
        }

        for (i in 0 until ops.length()) {
            val op = ops.getJSONObject(i)
            val delayMs = op.optLong("delay_ms", 0L).coerceIn(0L, 10000L)

            val res: JSONObject = when {
                op.has("tap") -> {
                    val arr = op.getJSONArray("tap")
                    val tParams = JSONObject().apply {
                        put("x", arr.getDouble(0))
                        put("y", arr.getDouble(1))
                        put("long_click", op.optBoolean("long_click", false))
                    }
                    forwardCommon(op, tParams)
                    cmdTap(tParams)
                }
                op.has("click") -> {
                    val clickVal = op.get("click")
                    val cParams = when (clickVal) {
                        is JSONObject -> JSONObject(clickVal.toString())
                        is String -> JSONObject().put("text", clickVal)
                        else -> JSONObject().put("node_id", op.getInt("click"))
                    }
                    forwardCommon(op, cParams)
                    cmdClick(cParams)
                }
                op.has("wait") -> cmdWait(op.getJSONObject("wait"))
                op.has("text") -> {
                    val tParams = JSONObject().apply {
                        put("text", op.getString("text"))
                        if (op.has("node_id")) put("node_id", op.getInt("node_id"))
                        if (op.has("key")) put("key", op.getString("key"))
                        put("clear_first", op.optBoolean("clear_first", false))
                        put("submit", op.optBoolean("submit", false))
                        if (op.has("clear_clipboard")) put("clear_clipboard", op.getBoolean("clear_clipboard"))
                    }
                    forwardCommon(op, tParams)
                    cmdType(tParams)
                }
                op.has("clipboard") -> cmdClipboardSet(JSONObject().put("text", op.getString("clipboard")))
                op.has("paste") -> {
                    val pParams = if (op.get("paste") is JSONObject) {
                        JSONObject(op.getJSONObject("paste").toString())
                    } else {
                        JSONObject()
                    }
                    forwardCommon(op, pParams)
                    cmdPaste(pParams)
                }
                op.has("key") -> {
                    val kParams = JSONObject().put("key", op.getString("key"))
                    forwardCommon(op, kParams)
                    cmdKey(kParams)
                }
                op.has("keys") -> {
                    val kParams = JSONObject().put("keys", op.getJSONArray("keys"))
                    forwardCommon(op, kParams)
                    cmdKey(kParams)
                }
                op.has("action") -> {
                    val aParams = JSONObject().put("action", op.getString("action"))
                    forwardCommon(op, aParams)
                    cmdAction(aParams)
                }
                op.has("launch") -> cmdLaunch(JSONObject().put("package_or_name", op.getString("launch")))
                op.has("open") -> cmdOpenFile(JSONObject().put("path", op.getString("open")))
                op.has("open_url") -> {
                    val uVal = op.get("open_url")
                    val uParams = if (uVal is JSONObject) JSONObject(uVal.toString()) else JSONObject().put("url", op.getString("open_url"))
                    forwardCommon(op, uParams)
                    cmdOpenUrl(uParams)
                }
                op.has("scroll_until") -> cmdScrollUntil(op.getJSONObject("scroll_until"))
                op.has("swipe") -> {
                    val arr = op.getJSONArray("swipe")
                    val sParams = JSONObject().apply {
                        put("start_x", arr.getDouble(0))
                        put("start_y", arr.getDouble(1))
                        put("end_x", arr.getDouble(2))
                        put("end_y", arr.getDouble(3))
                        if (arr.length() >= 5) put("duration_ms", arr.getLong(4))
                    }
                    forwardCommon(op, sParams)
                    cmdSwipe(sParams)
                }
                op.has("hold_and_drag") -> {
                    val hdParams = JSONObject(op.getJSONObject("hold_and_drag").toString())
                    forwardCommon(op, hdParams)
                    cmdHoldAndDrag(hdParams)
                }
                op.has("gesture") -> {
                    val gParams = JSONObject(op.getJSONObject("gesture").toString())
                    forwardCommon(op, gParams)
                    cmdGesture(gParams)
                }
                else -> errorJson("invalid_params", "Unknown batch op at index $i")
            }

            results.put(JSONObject().apply {
                put("index", i)
                put("ok", res.optBoolean("ok", false))
                if (res.has("data")) put("data", res.get("data"))
                if (res.has("error")) put("error", res.get("error"))
            })
            completed++

            if (!res.optBoolean("ok", false)) {
                allOk = false
                if (stopOnFailure) break
            }
            if (delayMs > 0 && i < ops.length() - 1) {
                Thread.sleep(delayMs)
            }
        }

        val finalSnap = captureSnapshot(bumpGeneration = false)
        val outData = JSONObject().apply {
            put("all_ok", allOk)
            put("completed", completed)
            put("total", ops.length())
            put("screen_hash", finalSnap.screenHash)
            put("app_hash", finalSnap.appHash)
            put("screen_version", screenVersion.get())
            put("ime_up", finalSnap.imeUp)
            put("foreground_package", finalSnap.foregroundPackage)
            put("results", results)
        }
        attachGenerationMeta(outData, checkedGen)
        return okJson(outData)
    }

    // =========================================================================
    // File Receiver & Finger Gestures
    // =========================================================================
    private fun cmdReceiveFile(params: JSONObject): JSONObject {
        val fetchUrl = params.optString("fetch_url", "").trim()
        val filename = params.optString("filename", "file.bin").trim().ifEmpty { "file.bin" }
        val mimeType = params.optString("mime_type", "application/octet-stream").trim()
        if (fetchUrl.isEmpty()) return errorJson("invalid_params", "fetch_url is required.")

        val client = OkHttpClient.Builder()
            .connectTimeout(15, TimeUnit.SECONDS)
            .readTimeout(45, TimeUnit.SECONDS)
            .build()

        val devSecret = BridgeConfig.getDeviceSecret(this)
        val reqBuilder = Request.Builder().url(fetchUrl).get()
        if (devSecret.isNotBlank()) {
            reqBuilder.header("Authorization", "Bearer $devSecret")
            reqBuilder.header("X-Custroll-Device-Secret", devSecret)
        }
        val req = reqBuilder.build()
        client.newCall(req).execute().use { resp ->
            if (!resp.isSuccessful) {
                return errorJson("download_failed", "Failed to fetch cached file: HTTP ${resp.code}")
            }
            val bytes = resp.body?.bytes() ?: return errorJson("download_failed", "Empty file body.")
            val values = ContentValues().apply {
                put(MediaStore.Downloads.DISPLAY_NAME, filename)
                put(MediaStore.Downloads.MIME_TYPE, mimeType)
                put(MediaStore.Downloads.RELATIVE_PATH, "${Environment.DIRECTORY_DOWNLOADS}/Custroll")
                put(MediaStore.Downloads.IS_PENDING, 1)
            }
            val resolver = contentResolver
            val uri = resolver.insert(MediaStore.Downloads.EXTERNAL_CONTENT_URI, values)
                ?: return errorJson("storage_error", "Failed to create file in Downloads/Custroll.")

            resolver.openOutputStream(uri)?.use { out ->
                out.write(bytes)
            } ?: return errorJson("storage_error", "Failed to open output stream for $filename.")

            val doneValues = ContentValues().apply { put(MediaStore.Downloads.IS_PENDING, 0) }
            resolver.update(uri, doneValues, null, null)

            BridgeConfig.log("Saved file: Downloads/Custroll/$filename (${bytes.size} bytes)")
            return okJson(JSONObject().apply {
                put("saved", true)
                put("filename", filename)
                put("path", "Download/Custroll/$filename")
                put("uri", uri.toString())
                put("size_bytes", bytes.size)
            })
        }
    }

    private fun cmdHoldAndDrag(params: JSONObject): JSONObject {
        val (checkedGen, genErr) = checkTreeGeneration(params)
        if (genErr != null) return genErr

        val sx = params.optDouble("start_x", -1.0).toFloat()
        val sy = params.optDouble("start_y", -1.0).toFloat()
        val ex = params.optDouble("end_x", -1.0).toFloat()
        val ey = params.optDouble("end_y", -1.0).toFloat()
        if (sx < 0f || sy < 0f || ex < 0f || ey < 0f) {
            return errorJson("invalid_params", "start_x, start_y, end_x, end_y are required.")
        }
        val holdMs = params.optLong("hold_ms", 600L).coerceIn(50L, 5000L)
        val moveMs = params.optLong("move_ms", 350L).coerceIn(50L, 5000L)
        val endHoldMs = params.optLong("end_hold_ms", 0L).coerceIn(0L, 5000L)

        val beforeSnap = captureSnapshot(bumpGeneration = false)
        val beforeVer = screenVersion.get()

        val holdPath = Path().apply { moveTo(sx, sy); lineTo(sx + 0.5f, sy + 0.5f) }
        val holdStroke = GestureDescription.StrokeDescription(holdPath, 0L, holdMs, true)
        if (!dispatchStrokeDescription(holdStroke, holdMs + 3000L)) {
            return errorJson("blocked", "Hold stage failed.")
        }

        val movePath = Path().apply { moveTo(sx + 0.5f, sy + 0.5f); lineTo(ex, ey) }
        val moveStroke = holdStroke.continueStroke(movePath, 0L, moveMs, endHoldMs > 0L)
        if (!dispatchStrokeDescription(moveStroke, moveMs + 3000L)) {
            return errorJson("blocked", "Drag stage failed.")
        }

        if (endHoldMs > 0L) {
            val endPath = Path().apply { moveTo(ex, ey); lineTo(ex + 0.5f, ey + 0.5f) }
            val endStroke = moveStroke.continueStroke(endPath, 0L, endHoldMs, false)
            if (!dispatchStrokeDescription(endStroke, endHoldMs + 3000L)) {
                return errorJson("blocked", "End hold stage failed.")
            }
        }

        val data = JSONObject().apply {
            put("hold_and_drag", true)
            put("start_x", sx.toInt())
            put("start_y", sy.toInt())
            put("end_x", ex.toInt())
            put("end_y", ey.toInt())
            put("hold_ms", holdMs)
            put("move_ms", moveMs)
        }
        attachDeliveryVerdict(data, beforeSnap, beforeVer, usedGestureOnly = true, tapX = sx.toInt(), tapY = sy.toInt())
        attachGenerationMeta(data, checkedGen)
        attachOptionalThumbnail(params, data)
        return okJson(data)
    }

    private fun cmdGesture(params: JSONObject): JSONObject {
        val (checkedGen, genErr) = checkTreeGeneration(params)
        if (genErr != null) return genErr

        val beforeSnap = captureSnapshot(bumpGeneration = false)
        val beforeVer = screenVersion.get()

        val strokesArr = params.optJSONArray("strokes")
        if (strokesArr != null && strokesArr.length() > 0) {
            val durationMs = params.optLong("duration_ms", 400L).coerceIn(50L, 5000L)
            val builder = GestureDescription.Builder()
            var added = 0
            for (i in 0 until strokesArr.length()) {
                val pts = strokesArr.optJSONArray(i) ?: continue
                if (pts.length() < 1) continue
                val path = Path()
                val first = pts.getJSONObject(0)
                val fx = first.optDouble("x", 0.0).toFloat()
                val fy = first.optDouble("y", 0.0).toFloat()
                path.moveTo(fx, fy)
                if (pts.length() == 1) {
                    path.lineTo(fx + 0.5f, fy + 0.5f)
                } else {
                    for (j in 1 until pts.length()) {
                        val pt = pts.getJSONObject(j)
                        path.lineTo(pt.optDouble("x", 0.0).toFloat(), pt.optDouble("y", 0.0).toFloat())
                    }
                }
                builder.addStroke(GestureDescription.StrokeDescription(path, 0L, durationMs))
                added++
            }
            if (added == 0) return errorJson("invalid_params", "No valid strokes provided.")
            val ok = dispatchBuiltGesture(builder.build(), durationMs + 4000L)
            return if (ok) {
                val data = JSONObject().apply { put("gesture", "multi_finger"); put("fingers", added) }
                attachDeliveryVerdict(data, beforeSnap, beforeVer, usedGestureOnly = true)
                attachGenerationMeta(data, checkedGen)
                okJson(data)
            } else {
                errorJson("blocked", "Multi-finger gesture failed.")
            }
        }

        val pointsArr = params.optJSONArray("points")
        if (pointsArr == null || pointsArr.length() == 0) {
            return errorJson("invalid_params", "Provide either 'points' or 'strokes'.")
        }

        var prevStroke: GestureDescription.StrokeDescription? = null
        var curX = 0f
        var curY = 0f

        for (i in 0 until pointsArr.length()) {
            val pt = pointsArr.getJSONObject(i)
            val x = pt.optDouble("x", 0.0).toFloat()
            val y = pt.optDouble("y", 0.0).toFloat()
            val holdMs = pt.optLong("hold_ms", if (i == 0) 80L else 0L).coerceIn(0L, 5000L)
            val moveMs = pt.optLong("move_ms", 250L).coerceIn(50L, 5000L)
            val isLastPoint = (i == pointsArr.length() - 1)

            if (i == 0) {
                val p = Path().apply { moveTo(x, y); lineTo(x + 0.5f, y + 0.5f) }
                val dur = holdMs.coerceAtLeast(50L)
                val stroke = GestureDescription.StrokeDescription(p, 0L, dur, !isLastPoint)
                if (!dispatchStrokeDescription(stroke, dur + 3000L)) {
                    return errorJson("blocked", "Gesture failed at point 0.")
                }
                prevStroke = stroke
                curX = x + 0.5f
                curY = y + 0.5f
            } else {
                val movePath = Path().apply { moveTo(curX, curY); lineTo(x, y) }
                val moveStroke = prevStroke!!.continueStroke(movePath, 0L, moveMs, (!isLastPoint) || (holdMs > 0L))
                if (!dispatchStrokeDescription(moveStroke, moveMs + 3000L)) {
                    return errorJson("blocked", "Gesture move failed at point $i.")
                }
                prevStroke = moveStroke
                curX = x
                curY = y

                if (holdMs > 0L) {
                    val holdPath = Path().apply { moveTo(curX, curY); lineTo(curX + 0.5f, curY + 0.5f) }
                    val holdStroke = prevStroke!!.continueStroke(holdPath, 0L, holdMs, !isLastPoint)
                    if (!dispatchStrokeDescription(holdStroke, holdMs + 3000L)) {
                        return errorJson("blocked", "Gesture hold failed at point $i.")
                    }
                    prevStroke = holdStroke
                    curX += 0.5f
                    curY += 0.5f
                }
            }
        }

        val data = JSONObject().apply {
            put("gesture", "continuous_path")
            put("points", pointsArr.length())
        }
        attachDeliveryVerdict(data, beforeSnap, beforeVer, usedGestureOnly = true)
        attachGenerationMeta(data, checkedGen)
        attachOptionalThumbnail(params, data)
        return okJson(data)
    }

    private fun performTapGesture(x: Float, y: Float, durationMs: Long): Boolean {
        val (sw, sh) = getScreenSize()
        val tx = x.coerceIn(1f, (sw - 2).coerceAtLeast(1).toFloat())
        val ty = y.coerceIn(1f, (sh - 2).coerceAtLeast(1).toFloat())
        val path = Path().apply {
            moveTo(tx, ty)
            lineTo(tx, ty)
        }
        val firstTry = dispatchStroke(path, durationMs)
        if (firstTry) return true
        // Retry once after a brief settle if MIUI / Android cancelled the gesture during a transition
        try { Thread.sleep(140L) } catch (_: InterruptedException) {}
        val retryPath = Path().apply {
            moveTo(tx, ty)
            lineTo(tx, ty)
        }
        return dispatchStroke(retryPath, durationMs)
    }

    private fun dispatchStroke(path: Path, durationMs: Long): Boolean {
        val stroke = GestureDescription.StrokeDescription(path, 0L, durationMs)
        return dispatchStrokeDescription(stroke, durationMs + 4000L)
    }

    private fun dispatchStrokeDescription(stroke: GestureDescription.StrokeDescription, timeoutMs: Long): Boolean {
        val gesture = GestureDescription.Builder().addStroke(stroke).build()
        return dispatchBuiltGesture(gesture, timeoutMs)
    }

    private fun dispatchBuiltGesture(gesture: GestureDescription, timeoutMs: Long): Boolean {
        val latch = CountDownLatch(1)
        var success = false
        val dispatchRunnable = Runnable {
            val dispatched = try {
                dispatchGesture(gesture, object : GestureResultCallback() {
                    override fun onCompleted(gestureDescription: GestureDescription?) {
                        success = true
                        latch.countDown()
                    }

                    override fun onCancelled(gestureDescription: GestureDescription?) {
                        success = false
                        latch.countDown()
                    }
                }, mainHandler)
            } catch (_: Exception) {
                false
            }
            if (!dispatched) {
                success = false
                latch.countDown()
            }
        }
        if (Looper.myLooper() == Looper.getMainLooper()) {
            dispatchRunnable.run()
        } else {
            mainHandler.post(dispatchRunnable)
        }
        latch.await(timeoutMs, TimeUnit.MILLISECONDS)
        return success
    }

    // =========================================================================
    // v3.6.0: Notifications, Toasts, Open URL, Two-Way File Relay, Device Info
    // =========================================================================
    private fun noticeToJson(n: CapturedNotice): JSONObject = JSONObject().apply {
        put("id", n.id)
        put("kind", n.kind)
        put("package", n.packageName)
        if (n.title.isNotEmpty()) put("title", n.title)
        put("text", n.text)
        if (n.subText.isNotEmpty()) put("sub_text", n.subText)
        put("timestamp_ms", n.timestampMs)
        put("source", n.source)
        if (n.key.isNotEmpty()) put("key", n.key)
        if (n.kind == "notification") put("ongoing", n.ongoing)
    }

    private fun cmdNotifications(params: JSONObject): JSONObject {
        val pkgFilter = params.optString("package", "").trim()
        val query = params.optString("q", "").trim()
        val sinceMs = params.optLong("since_ms", 0L)
        val limit = params.optInt("limit", 50).coerceIn(1, 100)
        val hideSensitive = params.optBoolean("hide_sensitive", BridgeConfig.isHideSensitiveEnabled(this))

        val listener = BridgeNotificationListenerService.instance
        val items = if (listener != null) {
            NotificationStore.mergeActiveAndRecent(listener.getActiveNotices(hideSensitive), sinceMs, pkgFilter, query, limit, hideSensitive)
        } else {
            NotificationStore.queryNotifications(sinceMs, pkgFilter, query, limit, hideSensitive)
        }
        val arr = JSONArray()
        for (item in items) arr.put(noticeToJson(item))
        return okJson(JSONObject().apply {
            put("source", if (listener != null) "notification_listener" else "accessibility_events")
            put("listener_enabled", listener != null)
            put("count", arr.length())
            put("notifications", arr)
        })
    }

    private fun cmdToasts(params: JSONObject): JSONObject {
        val pkgFilter = params.optString("package", "").trim()
        val query = params.optString("q", "").trim()
        val sinceMs = params.optLong("since_ms", 0L)
        val limit = params.optInt("limit", 50).coerceIn(1, 50)
        val hideSensitive = params.optBoolean("hide_sensitive", BridgeConfig.isHideSensitiveEnabled(this))
        val items = NotificationStore.queryToasts(sinceMs, pkgFilter, query, limit, hideSensitive)
        val arr = JSONArray()
        for (item in items) arr.put(noticeToJson(item))
        return okJson(JSONObject().apply {
            put("count", arr.length())
            put("toasts", arr)
        })
    }

    private fun cmdOpenUrl(params: JSONObject): JSONObject {
        val (checkedGen, genErr) = checkTreeGeneration(params)
        if (genErr != null) return genErr

        val rawUrl = params.optString("url", "").trim()
        val explicitPkg = params.optString("package", "").trim()
        val isFast = params.optBoolean("fast", false) || !params.optBoolean("verify", true)
        if (rawUrl.isEmpty()) {
            return errorJson("invalid_params", "'url' is required (e.g. 'https://example.com' or 'tel:+1234567890').")
        }
        val uri = try { Uri.parse(rawUrl) } catch (_: Exception) { null }
        val scheme = uri?.scheme?.lowercase() ?: ""
        if (uri == null || scheme.isEmpty()) {
            return errorJson("invalid_params", "Invalid URL '$rawUrl': must include a scheme (e.g. https://, tel:, mailto:, whatsapp://).")
        }
        if (scheme == "file") {
            return errorJson("invalid_params", "file:// URLs are not supported by /api/open_url.", "Use POST /api/open for local files in Downloads.")
        }

        val viewIntent = Intent(Intent.ACTION_VIEW, uri).apply {
            addFlags(Intent.FLAG_ACTIVITY_NEW_TASK)
            if (explicitPkg.isNotEmpty()) setPackage(explicitPkg)
        }
        val handlers = packageManager.queryIntentActivities(viewIntent, PackageManager.MATCH_DEFAULT_ONLY)
        if (handlers.isEmpty()) {
            return errorJson(
                "no_handler",
                "No app on this device can handle URL scheme '$scheme'${if (explicitPkg.isNotEmpty()) " in package '$explicitPkg'" else ""}.",
                "Install a handler app or check the URL scheme."
            )
        }

        val beforeSnap = if (isFast) null else captureSnapshot(bumpGeneration = false)
        val beforeVer = screenVersion.get()
        try {
            startActivity(viewIntent)
        } catch (e: Exception) {
            return errorJson("no_handler", "Failed to open URL '$rawUrl': ${e.message}")
        }

        val data = JSONObject().apply {
            put("url", rawUrl)
            put("scheme", scheme)
            if (explicitPkg.isNotEmpty()) put("target_package", explicitPkg)
        }
        if (isFast) {
            data.put("injected", true)
            data.put("delivered", true)
            data.put("opened", true)
            data.put("handled", true)
            data.put("fast", true)
            data.put("fallback_used", false)
            data.put("screen_version", screenVersion.get())
        } else {
            attachDeliveryVerdict(data, beforeSnap!!, beforeVer, usedGestureOnly = false, settleMs = 400L)
            val handled = data.optBoolean("app_changed", false) || data.optBoolean("screen_changed", false)
            data.put("handled", handled)
            data.put("opened", handled)
        }
        attachGenerationMeta(data, checkedGen)
        attachOptionalThumbnail(params, data)
        return okJson(data)
    }

    private fun cmdListFiles(params: JSONObject): JSONObject {
        val subdir = params.optString("subdir", "").trim().trim('/')
        val q = params.optString("q", "").trim().lowercase()
        val limit = params.optInt("limit", 50).coerceIn(1, 200)

        val projection = arrayOf(
            MediaStore.Downloads._ID,
            MediaStore.Downloads.DISPLAY_NAME,
            MediaStore.Downloads.RELATIVE_PATH,
            MediaStore.Downloads.MIME_TYPE,
            MediaStore.Downloads.SIZE,
            MediaStore.Downloads.DATE_MODIFIED
        )
        val sortOrder = "${MediaStore.Downloads.DATE_MODIFIED} DESC"
        val filesArr = JSONArray()

        contentResolver.query(
            MediaStore.Downloads.EXTERNAL_CONTENT_URI,
            projection,
            null,
            null,
            sortOrder
        )?.use { cursor ->
            val idCol = cursor.getColumnIndexOrThrow(MediaStore.Downloads._ID)
            val nameCol = cursor.getColumnIndexOrThrow(MediaStore.Downloads.DISPLAY_NAME)
            val relCol = cursor.getColumnIndexOrThrow(MediaStore.Downloads.RELATIVE_PATH)
            val mimeCol = cursor.getColumnIndexOrThrow(MediaStore.Downloads.MIME_TYPE)
            val sizeCol = cursor.getColumnIndexOrThrow(MediaStore.Downloads.SIZE)
            val modCol = cursor.getColumnIndexOrThrow(MediaStore.Downloads.DATE_MODIFIED)

            while (cursor.moveToNext() && filesArr.length() < limit) {
                val name = cursor.getString(nameCol) ?: continue
                val relPath = (cursor.getString(relCol) ?: "Download/").trimEnd('/')
                if (subdir.isNotEmpty() && !relPath.lowercase().contains(subdir.lowercase())) continue
                if (q.isNotEmpty() && !name.lowercase().contains(q) && !relPath.lowercase().contains(q)) continue

                val id = cursor.getLong(idCol)
                val mime = cursor.getString(mimeCol) ?: "application/octet-stream"
                val size = cursor.getLong(sizeCol)
                val modified = cursor.getLong(modCol)
                val uri = ContentUris.withAppendedId(MediaStore.Downloads.EXTERNAL_CONTENT_URI, id)

                filesArr.put(JSONObject().apply {
                    put("filename", name)
                    put("path", "$relPath/$name")
                    put("relative_path", relPath)
                    put("mime_type", mime)
                    put("size_bytes", size)
                    put("date_modified", modified)
                    put("uri", uri.toString())
                })
            }
        }

        return okJson(JSONObject().apply {
            put("count", filesArr.length())
            put("files", filesArr)
        })
    }

    private fun cmdPullFile(params: JSONObject): JSONObject {
        val rawPath = params.optString("path", "").trim()
        val pushUrl = params.optString("push_url", "").trim()
        val maxBytes = params.optLong("max_bytes", 25L * 1024L * 1024L).coerceIn(1024L, 50L * 1024L * 1024L)
        if (rawPath.isEmpty()) return errorJson("invalid_params", "'path' is required (e.g. 'Download/Custroll/file.pdf').")
        if (pushUrl.isEmpty()) return errorJson("invalid_params", "'push_url' is required.")

        val fileName = rawPath.substringAfterLast("/")
        val pathDirHint = if (rawPath.contains("/")) rawPath.substringBeforeLast("/").trim('/').lowercase() else ""

        val projection = arrayOf(
            MediaStore.Downloads._ID,
            MediaStore.Downloads.DISPLAY_NAME,
            MediaStore.Downloads.RELATIVE_PATH,
            MediaStore.Downloads.MIME_TYPE,
            MediaStore.Downloads.SIZE
        )
        var foundUri: Uri? = null
        var foundRel = "Download"
        var foundMime = "application/octet-stream"
        var foundSize = -1L

        contentResolver.query(
            MediaStore.Downloads.EXTERNAL_CONTENT_URI,
            projection,
            "${MediaStore.Downloads.DISPLAY_NAME} = ?",
            arrayOf(fileName),
            "${MediaStore.Downloads.DATE_MODIFIED} DESC"
        )?.use { cursor ->
            val idCol = cursor.getColumnIndexOrThrow(MediaStore.Downloads._ID)
            val relCol = cursor.getColumnIndexOrThrow(MediaStore.Downloads.RELATIVE_PATH)
            val mimeCol = cursor.getColumnIndexOrThrow(MediaStore.Downloads.MIME_TYPE)
            val sizeCol = cursor.getColumnIndexOrThrow(MediaStore.Downloads.SIZE)

            while (cursor.moveToNext()) {
                val rel = (cursor.getString(relCol) ?: "Download/").trimEnd('/')
                val uri = ContentUris.withAppendedId(MediaStore.Downloads.EXTERNAL_CONTENT_URI, cursor.getLong(idCol))
                val mime = cursor.getString(mimeCol) ?: "application/octet-stream"
                val size = cursor.getLong(sizeCol)
                if (foundUri == null) {
                    foundUri = uri; foundRel = rel; foundMime = mime; foundSize = size
                }
                if (pathDirHint.isNotEmpty() && rel.lowercase().endsWith(pathDirHint)) {
                    foundUri = uri; foundRel = rel; foundMime = mime; foundSize = size
                    break
                }
            }
        }

        val targetUri = foundUri ?: return errorJson(
            "not_found",
            "File '$fileName' not found in Downloads.",
            "Call GET /api/files/list to inspect available files."
        )
        if (foundSize > maxBytes) {
            return errorJson("invalid_params", "File '$fileName' ($foundSize bytes) exceeds max_bytes ($maxBytes).")
        }

        val bytes = contentResolver.openInputStream(targetUri)?.use { input ->
            val baos = ByteArrayOutputStream()
            val buf = ByteArray(16 * 1024)
            var total = 0L
            while (true) {
                val n = input.read(buf)
                if (n == -1) break
                total += n
                if (total > maxBytes) {
                    return errorJson("invalid_params", "File '$fileName' exceeds max_bytes ($maxBytes).")
                }
                baos.write(buf, 0, n)
            }
            baos.toByteArray()
        } ?: return errorJson("storage_error", "Could not read file '$fileName'.")

        val client = OkHttpClient.Builder()
            .connectTimeout(15, TimeUnit.SECONDS)
            .writeTimeout(45, TimeUnit.SECONDS)
            .readTimeout(30, TimeUnit.SECONDS)
            .build()
        val body = bytes.toRequestBody(foundMime.toMediaType())
        val devSecret = BridgeConfig.getDeviceSecret(this)
        val reqBuilder = Request.Builder()
            .url(pushUrl)
            .header("X-Filename", fileName)
            .header("X-Mime-Type", foundMime)
            .post(body)
        if (devSecret.isNotBlank()) {
            reqBuilder.header("Authorization", "Bearer $devSecret")
            reqBuilder.header("X-Custroll-Device-Secret", devSecret)
        }
        val req = reqBuilder.build()

        client.newCall(req).execute().use { resp ->
            if (!resp.isSuccessful) {
                return errorJson("download_failed", "Failed to upload file to relay: HTTP ${resp.code}")
            }
        }

        BridgeConfig.log("Sent file to agent: $foundRel/$fileName (${bytes.size} bytes)")
        return okJson(JSONObject().apply {
            put("pulled", true)
            put("filename", fileName)
            put("path", "$foundRel/$fileName")
            put("mime_type", foundMime)
            put("size_bytes", bytes.size)
        })
    }

    private fun cmdDeviceInfo(): JSONObject {
        val (w, h) = getScreenSize()
        val dm = resources.displayMetrics
        val pm = getSystemService(Context.POWER_SERVICE) as PowerManager
        val km = getSystemService(Context.KEYGUARD_SERVICE) as KeyguardManager

        // Battery info via sticky broadcast
        val battIntent = registerReceiver(null, IntentFilter(Intent.ACTION_BATTERY_CHANGED))
        val level = battIntent?.getIntExtra(BatteryManager.EXTRA_LEVEL, -1) ?: -1
        val scale = battIntent?.getIntExtra(BatteryManager.EXTRA_SCALE, 100) ?: 100
        val battPct = if (level >= 0 && scale > 0) ((level * 100) / scale) else -1
        val status = battIntent?.getIntExtra(BatteryManager.EXTRA_STATUS, -1) ?: -1
        val charging = status == BatteryManager.BATTERY_STATUS_CHARGING || status == BatteryManager.BATTERY_STATUS_FULL
        val plugged = battIntent?.getIntExtra(BatteryManager.EXTRA_PLUGGED, 0) ?: 0
        val chargeType = when {
            (plugged and BatteryManager.BATTERY_PLUGGED_AC) != 0 -> "ac"
            (plugged and BatteryManager.BATTERY_PLUGGED_USB) != 0 -> "usb"
            (plugged and BatteryManager.BATTERY_PLUGGED_WIRELESS) != 0 -> "wireless"
            else -> "none"
        }
        val tempTenths = battIntent?.getIntExtra(BatteryManager.EXTRA_TEMPERATURE, -1) ?: -1

        // Network info
        val cm = getSystemService(Context.CONNECTIVITY_SERVICE) as ConnectivityManager
        val caps = try { cm.getNetworkCapabilities(cm.activeNetwork) } catch (_: Exception) { null }
        val wifiConnected = caps?.hasTransport(NetworkCapabilities.TRANSPORT_WIFI) == true
        val netType = when {
            caps == null -> "none"
            wifiConnected -> "wifi"
            caps.hasTransport(NetworkCapabilities.TRANSPORT_CELLULAR) -> "cellular"
            caps.hasTransport(NetworkCapabilities.TRANSPORT_ETHERNET) -> "ethernet"
            caps.hasTransport(NetworkCapabilities.TRANSPORT_VPN) -> "vpn"
            else -> "other"
        }

        // Audio / volume info
        val am = getSystemService(Context.AUDIO_SERVICE) as AudioManager
        val volMedia = am.getStreamVolume(AudioManager.STREAM_MUSIC)
        val volMediaMax = am.getStreamMaxVolume(AudioManager.STREAM_MUSIC)
        val volRing = am.getStreamVolume(AudioManager.STREAM_RING)
        val volRingMax = am.getStreamMaxVolume(AudioManager.STREAM_RING)
        val ringerMode = when (am.ringerMode) {
            AudioManager.RINGER_MODE_SILENT -> "silent"
            AudioManager.RINGER_MODE_VIBRATE -> "vibrate"
            else -> "normal"
        }

        val pInfo = try { packageManager.getPackageInfo(packageName, 0) } catch (_: Exception) { null }
        val vCode = if (pInfo != null && Build.VERSION.SDK_INT >= Build.VERSION_CODES.P) pInfo.longVersionCode else 11L
        val vName = pInfo?.versionName ?: "3.7.0"

        return okJson(JSONObject().apply {
            put("device_model", "${Build.MANUFACTURER} ${Build.MODEL}".trim())
            put("android_version", Build.VERSION.RELEASE ?: Build.VERSION.SDK_INT.toString())
            put("sdk_int", Build.VERSION.SDK_INT)
            put("app_version_name", vName)
            put("app_version_code", vCode)
            put("battery_percent", battPct)
            put("charging", charging)
            put("charge_type", chargeType)
            if (tempTenths >= 0) put("battery_temperature_c", tempTenths / 10.0)
            put("network_connected", caps != null)
            put("network_type", netType)
            put("wifi_connected", wifiConnected)
            put("screen_on", pm.isInteractive)
            put("keyguard_locked", km.isKeyguardLocked)
            put("screen_width", w)
            put("screen_height", h)
            put("density_dpi", dm.densityDpi)
            put("rotation", getRotationDegrees())
            put("volume_media", volMedia)
            put("volume_media_max", volMediaMax)
            put("volume_ring", volRing)
            put("volume_ring_max", volRingMax)
            put("ringer_mode", ringerMode)
            put("notification_listener_enabled", BridgeNotificationListenerService.isConnected())
        })
    }

    // =========================================================================
    // v3.7.0: Agent Incoming Call (rings phone like a call & plays audio / TTS)
    // =========================================================================
    private fun cmdIncomingCall(params: JSONObject): JSONObject {
        val callId = params.optString("call_id", "").trim().ifEmpty { UUID.randomUUID().toString().take(12) }
        val callerName = params.optString("caller_name", "Custroll AI Agent").trim().ifEmpty { "Custroll AI Agent" }
        val message = params.optString("message", "").trim()
        val audioFetchUrl = params.optString("audio_fetch_url", "").trim()
            .ifEmpty { params.optString("audio_url", "").trim() }
        val language = params.optString("language", "").trim()
        val speechRate = params.optDouble("speech_rate", 1.0).toFloat().coerceIn(0.5f, 2.0f)
        val ringTimeoutS = params.optInt("ring_timeout_s", 35).coerceIn(5, 120)
        val waitForAnswer = params.optBoolean("wait_for_answer", true)
        val autoHangUp = params.optBoolean("auto_hang_up", true)

        val validationErr = CallValidator.validate(message, audioFetchUrl)
        if (validationErr != null) {
            return errorJson("invalid_params", validationErr)
        }

        // Pre-download audio before ringing so playback starts instantaneously when user answers
        var localAudioPath = ""
        if (audioFetchUrl.isNotEmpty()) {
            try {
                val client = OkHttpClient.Builder()
                    .connectTimeout(15, TimeUnit.SECONDS)
                    .readTimeout(45, TimeUnit.SECONDS)
                    .build()
                val devSecret = BridgeConfig.getDeviceSecret(this)
                val httpBase = BridgeConfig.getHttpBaseUrl(this)
                val reqBuilder = Request.Builder().url(audioFetchUrl).get()
                if (devSecret.isNotBlank() && httpBase.isNotBlank() && audioFetchUrl.startsWith(httpBase, ignoreCase = true)) {
                    reqBuilder.header("Authorization", "Bearer $devSecret")
                    reqBuilder.header("X-Custroll-Device-Secret", devSecret)
                }
                val req = reqBuilder.build()
                client.newCall(req).execute().use { resp ->
                    if (!resp.isSuccessful) {
                        if (message.isEmpty()) {
                            return errorJson("download_failed", "Failed to download call audio: HTTP ${resp.code}")
                        }
                    } else {
                        val bytes = resp.body?.bytes()
                        if (bytes != null && bytes.isNotEmpty()) {
                            val dir = File(cacheDir, "call_audio").apply { mkdirs() }
                            val f = File(dir, "call_${callId}.audio")
                            f.writeBytes(bytes)
                            localAudioPath = f.absolutePath
                        } else if (message.isEmpty()) {
                            return errorJson("download_failed", "Downloaded call audio was empty.")
                        }
                    }
                }
            } catch (e: Exception) {
                if (message.isEmpty()) {
                    return errorJson("download_failed", "Error downloading call audio: ${e.message}")
                }
            }
        }

        val spec = CallSpec(
            callId = callId,
            callerName = callerName,
            message = message,
            audioPath = localAudioPath,
            language = language,
            speechRate = speechRate,
            ringTimeoutMs = ringTimeoutS * 1000L,
            autoHangUpAfterAudio = autoHangUp
        )

        val (session, latch) = CallManager.startIncomingCall(this, spec)
        if (session == null || latch == null) {
            if (localAudioPath.isNotEmpty()) {
                try { File(localAudioPath).delete() } catch (_: Exception) {}
            }
            return errorJson(
                "busy",
                "Another agent call is already ringing or active on this device.",
                "Wait for the current call to finish or cancel it via DELETE /api/calls/{call_id}."
            )
        }

        BridgeConfig.log("Ringing user: $callerName (${spec.playbackMode})")

        if (!waitForAnswer) {
            return okJson(JSONObject().apply {
                put("call_id", callId)
                put("caller_name", callerName)
                put("status", "ringing")
                put("playback_mode", spec.playbackMode)
                put("ring_timeout_s", ringTimeoutS)
            })
        }

        // Wait until user answers + finishes playback, declines, hangs up, cancels, or misses
        val maxWaitMs = (ringTimeoutS * 1000L) + 120_000L
        latch.await(maxWaitMs, TimeUnit.MILLISECONDS)
        val outcome = session.snapshotOutcome()
        return okJson(JSONObject().apply {
            put("call_id", outcome.callId)
            put("caller_name", outcome.callerName)
            put("status", outcome.statusName)
            put("answered", outcome.answered)
            put("playback_mode", outcome.playbackMode)
            put("ring_duration_ms", outcome.ringDurationMs)
            put("total_duration_ms", outcome.totalDurationMs)
            if (outcome.errorMessage.isNotEmpty()) {
                put("error_message", outcome.errorMessage)
            }
        })
    }

    private fun cmdCancelCall(params: JSONObject): JSONObject {
        val callId = params.optString("call_id", "").trim()
        val cancelled = CallManager.cancelCall(this, callId.ifEmpty { null })
        return okJson(JSONObject().apply {
            put("call_id", callId)
            put("cancelled", cancelled)
        })
    }
}
