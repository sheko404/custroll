package com.aibridge.android

import android.content.Context
import android.os.Build
import java.text.SimpleDateFormat
import java.util.Date
import java.util.Locale
import java.util.UUID
import java.util.concurrent.CopyOnWriteArrayList

object BridgeConfig {
    private const val PREFS = "android_ai_bridge_prefs"
    private const val KEY_URL = "server_url"
    private const val KEY_TOKEN = "auth_token"
    private const val KEY_DEVICE_ID = "device_id"
    private const val KEY_DEVICE_NAME = "device_name"
    private const val KEY_SETUP_DONE = "setup_done"
    private const val KEY_TWO_FACTOR = "two_factor_enabled"
    private const val KEY_WANT_CONNECTED = "want_connected"

    val DEFAULT_SERVER_URL: String = BuildConfig.DEFAULT_SERVER_URL.trim()
    val GITHUB_REPO: String = BuildConfig.GITHUB_REPO.trim().ifEmpty { "sheko404/custroll" }

    @Volatile
    var connectionStatus: String = "Disconnected"

    @Volatile
    var isBridgeRunning: Boolean = false

    private val logs = CopyOnWriteArrayList<String>()
    private val listeners = CopyOnWriteArrayList<() -> Unit>()

    fun addListener(listener: () -> Unit) {
        listeners.add(listener)
    }

    fun removeListener(listener: () -> Unit) {
        listeners.remove(listener)
    }

    fun notifyListeners() {
        for (l in listeners) {
            try {
                l()
            } catch (_: Exception) {
            }
        }
    }

    fun log(msg: String) {
        val ts = SimpleDateFormat("HH:mm:ss", Locale.US).format(Date())
        logs.add("[$ts] $msg")
        while (logs.size > 60) {
            logs.removeAt(0)
        }
        notifyListeners()
    }

    fun getLogsText(): String = logs.joinToString("\n")

    fun normalizeServerUrl(raw: String): String {
        val trimmed = raw.trim().trimEnd('/')
        if (trimmed.isEmpty()) return ""
        return when {
            trimmed.startsWith("wss://", ignoreCase = true) -> "wss://" + trimmed.substring(6)
            trimmed.startsWith("ws://", ignoreCase = true) -> "ws://" + trimmed.substring(5)
            trimmed.startsWith("https://", ignoreCase = true) -> "wss://" + trimmed.substring(8)
            trimmed.startsWith("http://", ignoreCase = true) -> "ws://" + trimmed.substring(7)
            else -> "wss://$trimmed"
        }
    }

    fun getServerUrl(ctx: Context): String {
        val sp = ctx.getSharedPreferences(PREFS, Context.MODE_PRIVATE)
        val saved = sp.getString(KEY_URL, DEFAULT_SERVER_URL)?.trim().orEmpty()
        return if (saved.isNotEmpty()) normalizeServerUrl(saved) else normalizeServerUrl(DEFAULT_SERVER_URL)
    }

    fun setServerUrl(ctx: Context, rawUrl: String): Boolean {
        val normalized = normalizeServerUrl(rawUrl)
        val sp = ctx.getSharedPreferences(PREFS, Context.MODE_PRIVATE)
        val previous = getServerUrl(ctx)
        val changed = !normalized.equals(previous, ignoreCase = true)
        val editor = sp.edit().putString(KEY_URL, normalized)
        if (changed) {
            editor.putString(KEY_TOKEN, "")
        }
        editor.apply()
        notifyListeners()
        return changed
    }

    fun getToken(ctx: Context): String {
        val sp = ctx.getSharedPreferences(PREFS, Context.MODE_PRIVATE)
        return sp.getString(KEY_TOKEN, "") ?: ""
    }

    fun getDeviceId(ctx: Context): String {
        val sp = ctx.getSharedPreferences(PREFS, Context.MODE_PRIVATE)
        var id = sp.getString(KEY_DEVICE_ID, null)
        if (id.isNullOrBlank()) {
            id = "android-${UUID.randomUUID().toString().take(8)}"
            sp.edit().putString(KEY_DEVICE_ID, id).apply()
        }
        return id
    }

    fun getDeviceName(ctx: Context): String {
        val sp = ctx.getSharedPreferences(PREFS, Context.MODE_PRIVATE)
        val defaultName = "${Build.MANUFACTURER} ${Build.MODEL}".trim()
        return sp.getString(KEY_DEVICE_NAME, defaultName) ?: defaultName
    }

    fun isSetupDone(ctx: Context): Boolean {
        val sp = ctx.getSharedPreferences(PREFS, Context.MODE_PRIVATE)
        return sp.getBoolean(KEY_SETUP_DONE, false)
    }

    fun setSetupDone(ctx: Context, done: Boolean) {
        val sp = ctx.getSharedPreferences(PREFS, Context.MODE_PRIVATE)
        sp.edit().putBoolean(KEY_SETUP_DONE, done).apply()
    }

    fun isTwoFactorEnabled(ctx: Context): Boolean {
        val sp = ctx.getSharedPreferences(PREFS, Context.MODE_PRIVATE)
        // Enabled by default for security on first use; user can optionally disable in Settings
        return sp.getBoolean(KEY_TWO_FACTOR, true)
    }

    fun setTwoFactorEnabled(ctx: Context, enabled: Boolean) {
        val sp = ctx.getSharedPreferences(PREFS, Context.MODE_PRIVATE)
        sp.edit().putBoolean(KEY_TWO_FACTOR, enabled).apply()
        notifyListeners()
    }

    fun isWantConnected(ctx: Context): Boolean {
        val sp = ctx.getSharedPreferences(PREFS, Context.MODE_PRIVATE)
        return sp.getBoolean(KEY_WANT_CONNECTED, false)
    }

    fun setWantConnected(ctx: Context, want: Boolean) {
        val sp = ctx.getSharedPreferences(PREFS, Context.MODE_PRIVATE)
        sp.edit().putBoolean(KEY_WANT_CONNECTED, want).apply()
    }

    fun getHttpBaseUrl(ctx: Context): String {
        val ws = getServerUrl(ctx)
        if (ws.isBlank()) return ""
        return ws
            .replaceFirst("^ws://".toRegex(RegexOption.IGNORE_CASE), "http://")
            .replaceFirst("^wss://".toRegex(RegexOption.IGNORE_CASE), "https://")
            .trimEnd('/')
    }

    fun save(ctx: Context, url: String, token: String, deviceName: String) {
        val sp = ctx.getSharedPreferences(PREFS, Context.MODE_PRIVATE)
        sp.edit()
            .putString(KEY_URL, normalizeServerUrl(url))
            .putString(KEY_TOKEN, token.trim())
            .putString(KEY_DEVICE_NAME, deviceName.trim().ifEmpty { "${Build.MANUFACTURER} ${Build.MODEL}" })
            .apply()
    }
}
