package com.aibridge.android

import android.content.Context
import okhttp3.OkHttpClient
import okhttp3.Request
import org.json.JSONObject
import java.io.File
import java.text.SimpleDateFormat
import java.util.Date
import java.util.Locale
import java.util.concurrent.Executors

data class AuditEntry(
    val timeIso: String,
    val deviceId: String,
    val clientIp: String,
    val agentName: String,
    val endpoint: String,
    val twoFactorDecision: String
)

object AuditLogManager {
    private const val LOCAL_FILE_NAME = "audit_trail.jsonl"
    private val httpClient = OkHttpClient()
    private val ioExecutor = Executors.newSingleThreadExecutor()
    private val fileLock = Any()

    fun appendLocal(ctx: Context, command: String, decision: String = "executed") {
        val appCtx = ctx.applicationContext
        val nowIso = SimpleDateFormat("yyyy-MM-dd'T'HH:mm:ss'Z'", Locale.US).format(Date())
        val rec = JSONObject().apply {
            put("time_iso", nowIso)
            put("device_id", BridgeConfig.getDeviceId(appCtx))
            put("client_ip", "bridge")
            put("agent_name", BridgeConfig.activeControlLabel.ifBlank { "Agent" })
            put("endpoint", "CMD $command")
            put("two_factor_decision", decision)
        }
        synchronized(fileLock) {
            try {
                File(appCtx.filesDir, LOCAL_FILE_NAME).appendText(rec.toString() + "\n")
            } catch (_: Exception) {
            }
        }
    }

    fun readLocalRecent(ctx: Context, limit: Int = 50): List<AuditEntry> {
        val file = File(ctx.applicationContext.filesDir, LOCAL_FILE_NAME)
        if (!file.exists()) return emptyList()
        val lines = synchronized(fileLock) {
            try {
                file.readLines()
            } catch (_: Exception) {
                emptyList()
            }
        }
        return lines.takeLast(limit.coerceIn(1, 200)).reversed().mapNotNull { parseLine(it) }
    }

    private fun parseLine(line: String): AuditEntry? {
        return try {
            val j = JSONObject(line)
            AuditEntry(
                timeIso = j.optString("time_iso", ""),
                deviceId = j.optString("device_id", ""),
                clientIp = j.optString("client_ip", ""),
                agentName = j.optString("agent_name", ""),
                endpoint = j.optString("endpoint", ""),
                twoFactorDecision = j.optString("two_factor_decision", "")
            )
        } catch (_: Exception) {
            null
        }
    }

    fun fetchRecent(ctx: Context, limit: Int = 50, onDone: (List<AuditEntry>) -> Unit) {
        val appCtx = ctx.applicationContext
        val devSecret = BridgeConfig.getDeviceSecret(appCtx)
        val httpBase = BridgeConfig.getHttpBaseUrl(appCtx)
        ioExecutor.execute {
            if (devSecret.isNotBlank() && httpBase.isNotBlank()) {
                try {
                    val req = Request.Builder()
                        .url("$httpBase/api/audit?limit=$limit")
                        .header("Authorization", "Bearer $devSecret")
                        .header("X-Custroll-Device-Secret", devSecret)
                        .get()
                        .build()
                    httpClient.newCall(req).execute().use { resp ->
                        if (resp.isSuccessful) {
                            val body = resp.body?.string() ?: "{}"
                            val arr = JSONObject(body).optJSONArray("entries")
                            if (arr != null) {
                                val out = mutableListOf<AuditEntry>()
                                for (i in 0 until arr.length()) {
                                    val o = arr.optJSONObject(i) ?: continue
                                    out.add(
                                        AuditEntry(
                                            timeIso = o.optString("time_iso", ""),
                                            deviceId = o.optString("device_id", ""),
                                            clientIp = o.optString("client_ip", ""),
                                            agentName = o.optString("agent_name", ""),
                                            endpoint = o.optString("endpoint", ""),
                                            twoFactorDecision = o.optString("two_factor_decision", "")
                                        )
                                    )
                                }
                                onDone(out)
                                return@execute
                            }
                        }
                    }
                } catch (_: Exception) {
                }
            }
            onDone(readLocalRecent(appCtx, limit))
        }
    }
}
