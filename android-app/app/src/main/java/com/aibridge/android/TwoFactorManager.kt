package com.aibridge.android

import android.app.Notification
import android.app.NotificationChannel
import android.app.NotificationManager
import android.app.PendingIntent
import android.content.Context
import android.content.Intent
import android.media.AudioAttributes
import android.media.RingtoneManager
import androidx.core.app.NotificationCompat
import okhttp3.MediaType.Companion.toMediaType
import okhttp3.OkHttpClient
import okhttp3.Request
import okhttp3.RequestBody.Companion.toRequestBody
import org.json.JSONObject
import java.util.concurrent.CopyOnWriteArrayList
import java.util.concurrent.Executors

data class TwoFactorRequest(
    val challengeId: String,
    val clientIp: String,
    val location: String,
    val agentName: String = "Unidentified Agent",
    val userAgent: String,
    val endpoint: String,
    val method: String = "",
    val path: String = "",
    val nonce: String = "",
    val timestampSec: Long,
    val timeoutSec: Int,
    val receivedAtMs: Long = System.currentTimeMillis()
) {
    fun remainingSeconds(nowMs: Long = System.currentTimeMillis()): Int {
        val elapsed = ((nowMs - receivedAtMs) / 1000L).toInt().coerceAtLeast(0)
        return (timeoutSec - elapsed).coerceAtLeast(0)
    }

    companion object {
        fun fromJson(json: JSONObject): TwoFactorRequest? {
            val id = json.optString("challenge_id", "").trim()
            if (id.isEmpty()) return null
            return TwoFactorRequest(
                challengeId = id,
                clientIp = json.optString("client_ip", "Unknown").ifBlank { "Unknown" },
                location = json.optString("location", "Unknown location").ifBlank { "Unknown location" },
                agentName = json.optString("agent_name", "Unidentified Agent").ifBlank { "Unidentified Agent" },
                userAgent = json.optString("user_agent", "Unknown Client").ifBlank { "Unknown Client" },
                endpoint = json.optString("endpoint", "Login").ifBlank { "Login" },
                method = json.optString("method", "").trim(),
                path = json.optString("path", "").trim(),
                nonce = json.optString("nonce", "").trim(),
                timestampSec = json.optLong("timestamp", System.currentTimeMillis() / 1000L),
                timeoutSec = json.optInt("timeout_sec", 60).coerceIn(5, 600)
            )
        }
    }
}

data class TwoFactorRuleInfo(
    val ruleId: String,
    val clientIp: String,
    val mode: String,
    val location: String,
    val agentName: String,
    val expiresAtSec: Long
)

object TwoFactorDurationValidator {
    val UNITS = listOf("Minutes", "Hours", "Days", "Weeks")

    data class ValidationResult(
        val valid: Boolean,
        val value: Int = 0,
        val unitKey: String = "",
        val error: String = ""
    )

    fun validate(rawAmount: String, unitLabel: String): ValidationResult {
        val trimmed = rawAmount.trim()
        if (trimmed.isEmpty()) {
            return ValidationResult(false, error = "Please enter a number.")
        }
        val num = trimmed.toIntOrNull()
        if (num == null || num <= 0) {
            return ValidationResult(false, error = "Please enter a valid number greater than 0.")
        }
        val unitKey = unitLabel.trim().lowercase()
        val mult = when (unitKey) {
            "minute", "minutes" -> 60L
            "hour", "hours" -> 3600L
            "day", "days" -> 86400L
            "week", "weeks" -> 7L * 86400L
            else -> return ValidationResult(false, error = "Please choose Minutes, Hours, Days, or Weeks.")
        }
        val totalSec = num.toLong() * mult
        if (totalSec > 365L * 86400L) {
            return ValidationResult(false, error = "Duration cannot exceed 365 days.")
        }
        return ValidationResult(true, value = num, unitKey = unitKey)
    }
}

object TwoFactorManager {
    private const val CHANNEL_ID = "custroll_2fa_channel"
    private const val NOTIF_ID = 2002

    const val EXTRA_CHALLENGE_ID = "challenge_id"

    private val httpClient = OkHttpClient()
    private val ioExecutor = Executors.newSingleThreadExecutor()
    private val listeners = CopyOnWriteArrayList<(TwoFactorRequest?) -> Unit>()

    @Volatile
    private var activeRequest: TwoFactorRequest? = null

    fun getActiveRequest(): TwoFactorRequest? = activeRequest

    fun addListener(listener: (TwoFactorRequest?) -> Unit) {
        listeners.add(listener)
    }

    fun removeListener(listener: (TwoFactorRequest?) -> Unit) {
        listeners.remove(listener)
    }

    private fun notifyListeners() {
        val current = activeRequest
        for (l in listeners) {
            try {
                l(current)
            } catch (_: Exception) {
            }
        }
    }

    fun onRequestReceived(ctx: Context, payload: JSONObject) {
        val req = TwoFactorRequest.fromJson(payload) ?: return
        activeRequest = req
        BridgeConfig.log("2FA login request from ${req.clientIp} (${req.location})")
        showImmediateNotification(ctx.applicationContext, req)
        notifyListeners()
    }

    fun onCancelReceived(ctx: Context, challengeId: String) {
        val current = activeRequest
        if (current != null && (challengeId.isEmpty() || current.challengeId == challengeId)) {
            activeRequest = null
            dismissNotification(ctx.applicationContext)
            BridgeConfig.log("2FA request expired or cancelled.")
            notifyListeners()
        }
    }

    fun submitDecision(
        ctx: Context,
        challengeId: String,
        decision: String,
        durationValue: Int? = null,
        durationUnit: String = ""
    ) {
        val appCtx = ctx.applicationContext
        if (activeRequest?.challengeId == challengeId) {
            activeRequest = null
        }
        dismissNotification(appCtx)
        notifyListeners()

        val wsSent = BridgeWebSocketClient.activeClient?.sendTwoFactorResponse(
            challengeId = challengeId,
            decision = decision,
            durationValue = durationValue,
            durationUnit = durationUnit
        ) ?: false

        BridgeConfig.log("2FA decision sent: $decision (ws=$wsSent)")
        if (!wsSent) {
            postRespondHttpFallback(appCtx, challengeId, decision, durationValue, durationUnit)
        }
    }

    fun syncSettingToServer(ctx: Context, enabled: Boolean, onDone: ((Boolean) -> Unit)? = null) {
        val appCtx = ctx.applicationContext
        BridgeConfig.setTwoFactorEnabled(appCtx, enabled)
        BridgeWebSocketClient.activeClient?.sendTwoFactorSetting(enabled)

        val devSecret = BridgeConfig.getDeviceSecret(appCtx)
        val deviceId = BridgeConfig.getDeviceId(appCtx)
        val httpBase = BridgeConfig.getHttpBaseUrl(appCtx)
        if (devSecret.isBlank() || httpBase.isBlank()) {
            onDone?.invoke(true)
            return
        }

        ioExecutor.execute {
            var ok = false
            try {
                val payload = JSONObject().apply {
                    put("enabled", enabled)
                    put("device_id", deviceId)
                }.toString()
                val req = Request.Builder()
                    .url("$httpBase/api/2fa/settings")
                    .header("Authorization", "Bearer $devSecret")
                    .header("X-Custroll-Device-Secret", devSecret)
                    .post(payload.toRequestBody("application/json; charset=utf-8".toMediaType()))
                    .build()
                httpClient.newCall(req).execute().use { resp ->
                    ok = resp.isSuccessful
                }
            } catch (e: Exception) {
                BridgeConfig.log("2FA settings sync error: ${e.message}")
            }
            onDone?.invoke(ok)
        }
    }

    fun fetchSettingsInfo(ctx: Context, onDone: (Boolean, Boolean, Int) -> Unit) {
        val appCtx = ctx.applicationContext
        val devSecret = BridgeConfig.getDeviceSecret(appCtx)
        val deviceId = BridgeConfig.getDeviceId(appCtx)
        val httpBase = BridgeConfig.getHttpBaseUrl(appCtx)
        if (devSecret.isBlank() || httpBase.isBlank()) {
            onDone(false, BridgeConfig.isTwoFactorEnabled(appCtx), 0)
            return
        }
        ioExecutor.execute {
            try {
                val url = "$httpBase/api/2fa/settings?device_id=${java.net.URLEncoder.encode(deviceId, "UTF-8")}"
                val req = Request.Builder()
                    .url(url)
                    .header("Authorization", "Bearer $devSecret")
                    .header("X-Custroll-Device-Secret", devSecret)
                    .get()
                    .build()
                httpClient.newCall(req).execute().use { resp ->
                    val body = resp.body?.string() ?: "{}"
                    if (resp.isSuccessful) {
                        val json = JSONObject(body)
                        val enabled = json.optBoolean("enabled", BridgeConfig.isTwoFactorEnabled(appCtx))
                        val count = json.optInt("rules_count", 0)
                        onDone(true, enabled, count)
                    } else {
                        onDone(false, BridgeConfig.isTwoFactorEnabled(appCtx), 0)
                    }
                }
            } catch (_: Exception) {
                onDone(false, BridgeConfig.isTwoFactorEnabled(appCtx), 0)
            }
        }
    }

    fun fetchRules(ctx: Context, onDone: (Boolean, List<TwoFactorRuleInfo>) -> Unit) {
        val appCtx = ctx.applicationContext
        val devSecret = BridgeConfig.getDeviceSecret(appCtx)
        val deviceId = BridgeConfig.getDeviceId(appCtx)
        val httpBase = BridgeConfig.getHttpBaseUrl(appCtx)
        if (devSecret.isBlank() || httpBase.isBlank()) {
            onDone(false, emptyList())
            return
        }
        ioExecutor.execute {
            try {
                val url = "$httpBase/api/2fa/settings?device_id=${java.net.URLEncoder.encode(deviceId, "UTF-8")}"
                val req = Request.Builder()
                    .url(url)
                    .header("Authorization", "Bearer $devSecret")
                    .header("X-Custroll-Device-Secret", devSecret)
                    .get()
                    .build()
                httpClient.newCall(req).execute().use { resp ->
                    val body = resp.body?.string() ?: "{}"
                    if (!resp.isSuccessful) {
                        onDone(false, emptyList())
                        return@use
                    }
                    val rulesObj = JSONObject(body).optJSONObject("rules") ?: JSONObject()
                    val list = mutableListOf<TwoFactorRuleInfo>()
                    val keys = rulesObj.keys()
                    while (keys.hasNext()) {
                        val ip = keys.next()
                        val r = rulesObj.optJSONObject(ip) ?: continue
                        list.add(
                            TwoFactorRuleInfo(
                                ruleId = r.optString("rule_id", ip),
                                clientIp = r.optString("client_ip", ip),
                                mode = r.optString("mode", "always"),
                                location = r.optString("location", ""),
                                agentName = r.optString("agent_name", ""),
                                expiresAtSec = r.optDouble("expires_at", 0.0).toLong()
                            )
                        )
                    }
                    onDone(true, list)
                }
            } catch (_: Exception) {
                onDone(false, emptyList())
            }
        }
    }

    fun revokeRule(ctx: Context, ruleKey: String, onDone: (Boolean) -> Unit) {
        val appCtx = ctx.applicationContext
        val devSecret = BridgeConfig.getDeviceSecret(appCtx)
        val httpBase = BridgeConfig.getHttpBaseUrl(appCtx)
        if (devSecret.isBlank() || httpBase.isBlank() || ruleKey.isBlank()) {
            onDone(false)
            return
        }
        ioExecutor.execute {
            try {
                val encoded = java.net.URLEncoder.encode(ruleKey, "UTF-8")
                val req = Request.Builder()
                    .url("$httpBase/api/2fa/rules/$encoded")
                    .header("Authorization", "Bearer $devSecret")
                    .header("X-Custroll-Device-Secret", devSecret)
                    .delete()
                    .build()
                httpClient.newCall(req).execute().use { resp ->
                    onDone(resp.isSuccessful)
                }
            } catch (_: Exception) {
                onDone(false)
            }
        }
    }

    fun clearSavedApprovals(ctx: Context, onDone: (Boolean, Int) -> Unit) {
        val appCtx = ctx.applicationContext
        val devSecret = BridgeConfig.getDeviceSecret(appCtx)
        val httpBase = BridgeConfig.getHttpBaseUrl(appCtx)
        if (devSecret.isBlank() || httpBase.isBlank()) {
            onDone(false, 0)
            return
        }
        ioExecutor.execute {
            try {
                val req = Request.Builder()
                    .url("$httpBase/api/2fa/clear")
                    .header("Authorization", "Bearer $devSecret")
                    .header("X-Custroll-Device-Secret", devSecret)
                    .post("{}".toRequestBody("application/json; charset=utf-8".toMediaType()))
                    .build()
                httpClient.newCall(req).execute().use { resp ->
                    val body = resp.body?.string() ?: "{}"
                    if (resp.isSuccessful) {
                        val cleared = JSONObject(body).optInt("cleared", 0)
                        onDone(true, cleared)
                    } else {
                        onDone(false, 0)
                    }
                }
            } catch (_: Exception) {
                onDone(false, 0)
            }
        }
    }

    private fun postRespondHttpFallback(
        ctx: Context,
        challengeId: String,
        decision: String,
        durationValue: Int?,
        durationUnit: String
    ) {
        val devSecret = BridgeConfig.getDeviceSecret(ctx)
        val httpBase = BridgeConfig.getHttpBaseUrl(ctx)
        if (devSecret.isBlank() || httpBase.isBlank()) return
        ioExecutor.execute {
            try {
                val payload = JSONObject().apply {
                    put("challenge_id", challengeId)
                    put("decision", decision)
                    if (durationValue != null) put("duration_value", durationValue)
                    if (durationUnit.isNotEmpty()) put("duration_unit", durationUnit)
                }.toString()
                val req = Request.Builder()
                    .url("$httpBase/api/2fa/respond")
                    .header("Authorization", "Bearer $devSecret")
                    .header("X-Custroll-Device-Secret", devSecret)
                    .post(payload.toRequestBody("application/json; charset=utf-8".toMediaType()))
                    .build()
                httpClient.newCall(req).execute().close()
            } catch (e: Exception) {
                BridgeConfig.log("2FA HTTP fallback failed: ${e.message}")
            }
        }
    }

    private fun showImmediateNotification(ctx: Context, req: TwoFactorRequest) {
        try {
            val mgr = ctx.getSystemService(NotificationManager::class.java)
            val soundUri = RingtoneManager.getDefaultUri(RingtoneManager.TYPE_NOTIFICATION)
            val channel = NotificationChannel(
                CHANNEL_ID,
                "Two-Factor Authentication",
                NotificationManager.IMPORTANCE_HIGH
            ).apply {
                description = "Immediate login approval alerts for Custroll Two-Factor Authentication."
                enableVibration(true)
                vibrationPattern = longArrayOf(0, 250, 150, 250)
                lockscreenVisibility = Notification.VISIBILITY_PUBLIC
                setSound(
                    soundUri,
                    AudioAttributes.Builder()
                        .setUsage(AudioAttributes.USAGE_NOTIFICATION_EVENT)
                        .setContentType(AudioAttributes.CONTENT_TYPE_SONIFICATION)
                        .build()
                )
            }
            mgr.createNotificationChannel(channel)

            val tapIntent = Intent(ctx, TwoFactorApprovalActivity::class.java).apply {
                putExtra(EXTRA_CHALLENGE_ID, req.challengeId)
                flags = Intent.FLAG_ACTIVITY_NEW_TASK or Intent.FLAG_ACTIVITY_SINGLE_TOP or Intent.FLAG_ACTIVITY_CLEAR_TOP
            }
            val tapPending = PendingIntent.getActivity(
                ctx,
                NOTIF_ID,
                tapIntent,
                PendingIntent.FLAG_IMMUTABLE or PendingIntent.FLAG_UPDATE_CURRENT
            )

            val summary = "IP: ${req.clientIp} • ${req.location}\nTap to view details and allow or deny."
            val notif = NotificationCompat.Builder(ctx, CHANNEL_ID)
                .setSmallIcon(android.R.drawable.ic_lock_idle_lock)
                .setContentTitle("Someone is trying to log in")
                .setContentText("Tap to review login from ${req.clientIp} (${req.location})")
                .setStyle(NotificationCompat.BigTextStyle().bigText(summary))
                .setPriority(NotificationCompat.PRIORITY_HIGH)
                .setCategory(NotificationCompat.CATEGORY_ALARM)
                .setVisibility(NotificationCompat.VISIBILITY_PUBLIC)
                .setDefaults(NotificationCompat.DEFAULT_ALL)
                .setAutoCancel(false)
                .setOngoing(true)
                .setContentIntent(tapPending)
                .build()

            mgr.notify(NOTIF_ID, notif)
        } catch (e: Exception) {
            BridgeConfig.log("Failed to show 2FA notification: ${e.message}")
        }
    }

    fun dismissNotification(ctx: Context) {
        try {
            val mgr = ctx.getSystemService(NotificationManager::class.java)
            mgr.cancel(NOTIF_ID)
        } catch (_: Exception) {
        }
    }
}
