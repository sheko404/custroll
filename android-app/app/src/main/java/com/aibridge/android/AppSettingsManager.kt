package com.aibridge.android

import android.content.Context
import okhttp3.MediaType.Companion.toMediaType
import okhttp3.OkHttpClient
import okhttp3.Request
import okhttp3.RequestBody.Companion.toRequestBody
import org.json.JSONObject
import java.util.concurrent.Executors

/**
 * Syncs the two Settings switches ("Auto update" and
 * "Hide passwords and one-time codes from the agent") with GET/POST /api/settings
 * using the device credential.
 */
object AppSettingsManager {
    private val httpClient = OkHttpClient()
    private val ioExecutor = Executors.newSingleThreadExecutor()

    fun fetchSettings(
        ctx: Context,
        onResult: ((ok: Boolean, autoUpdateEnabled: Boolean, hideSensitive: Boolean) -> Unit)? = null
    ) {
        val appCtx = ctx.applicationContext
        val httpBase = BridgeConfig.getHttpBaseUrl(appCtx)
        val devSecret = BridgeConfig.getDeviceSecret(appCtx)
        val localAuto = BridgeConfig.isAutoUpdateEnabled(appCtx)
        val localHide = BridgeConfig.isHideSensitiveEnabled(appCtx)
        if (httpBase.isBlank() || devSecret.isBlank()) {
            onResult?.invoke(false, localAuto, localHide)
            return
        }
        ioExecutor.execute {
            try {
                val req = Request.Builder()
                    .url("$httpBase/api/settings")
                    .header("Authorization", "Bearer $devSecret")
                    .header("X-Custroll-Device-Secret", devSecret)
                    .get()
                    .build()
                httpClient.newCall(req).execute().use { resp ->
                    if (!resp.isSuccessful) {
                        onResult?.invoke(false, localAuto, localHide)
                        return@execute
                    }
                    val body = resp.body?.string() ?: "{}"
                    val json = JSONObject(body)
                    val autoUpd = if (json.has("auto_update_enabled")) {
                        json.optBoolean("auto_update_enabled", localAuto)
                    } else {
                        localAuto
                    }
                    val hideSens = if (json.has("hide_sensitive")) {
                        json.optBoolean("hide_sensitive", localHide)
                    } else {
                        localHide
                    }
                    BridgeConfig.setAutoUpdateEnabled(appCtx, autoUpd)
                    BridgeConfig.setHideSensitiveEnabled(appCtx, hideSens)
                    onResult?.invoke(true, autoUpd, hideSens)
                }
            } catch (_: Exception) {
                onResult?.invoke(false, localAuto, localHide)
            }
        }
    }

    fun syncAutoUpdate(ctx: Context, enabled: Boolean, onDone: ((Boolean) -> Unit)? = null) {
        val appCtx = ctx.applicationContext
        BridgeConfig.setAutoUpdateEnabled(appCtx, enabled)
        postSettings(appCtx, JSONObject().put("auto_update_enabled", enabled), onDone)
    }

    fun syncHideSensitive(ctx: Context, enabled: Boolean, onDone: ((Boolean) -> Unit)? = null) {
        val appCtx = ctx.applicationContext
        BridgeConfig.setHideSensitiveEnabled(appCtx, enabled)
        postSettings(appCtx, JSONObject().put("hide_sensitive", enabled), onDone)
    }

    private fun postSettings(ctx: Context, payload: JSONObject, onDone: ((Boolean) -> Unit)?) {
        val httpBase = BridgeConfig.getHttpBaseUrl(ctx)
        val devSecret = BridgeConfig.getDeviceSecret(ctx)
        if (httpBase.isBlank() || devSecret.isBlank()) {
            onDone?.invoke(false)
            return
        }
        ioExecutor.execute {
            var ok = false
            try {
                val body = payload.toString().toRequestBody("application/json; charset=utf-8".toMediaType())
                val req = Request.Builder()
                    .url("$httpBase/api/settings")
                    .header("Authorization", "Bearer $devSecret")
                    .header("X-Custroll-Device-Secret", devSecret)
                    .post(body)
                    .build()
                httpClient.newCall(req).execute().use { resp ->
                    ok = resp.isSuccessful
                }
            } catch (_: Exception) {
            }
            onDone?.invoke(ok)
        }
    }
}
