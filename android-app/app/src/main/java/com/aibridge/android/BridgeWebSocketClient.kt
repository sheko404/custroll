package com.aibridge.android

import android.app.NotificationChannel
import android.app.NotificationManager
import android.app.PendingIntent
import android.content.Context
import android.content.Intent
import android.net.ConnectivityManager
import android.net.Network
import android.net.NetworkCapabilities
import android.net.NetworkRequest
import android.os.Build
import androidx.core.app.NotificationCompat
import okhttp3.OkHttpClient
import okhttp3.Request
import okhttp3.Response
import okhttp3.WebSocket
import okhttp3.WebSocketListener
import org.json.JSONObject
import java.net.URLEncoder
import java.util.concurrent.Executors
import java.util.concurrent.ScheduledFuture
import java.util.concurrent.TimeUnit

class BridgeWebSocketClient(private val context: Context) {

    companion object {
        @Volatile
        var activeClient: BridgeWebSocketClient? = null
    }

    private val client = OkHttpClient.Builder()
        .pingInterval(25, TimeUnit.SECONDS)
        .readTimeout(0, TimeUnit.MILLISECONDS)
        .build()

    private val worker = Executors.newSingleThreadExecutor()
    private val fastWorker = Executors.newCachedThreadPool()
    private val scheduler = Executors.newSingleThreadScheduledExecutor()

    @Volatile
    private var webSocket: WebSocket? = null

    @Volatile
    private var shouldRun = false

    @Volatile
    private var isConnected = false

    @Volatile
    private var serverRestarting = false

    @Volatile
    private var lockedOutUntilMs = 0L

    @Volatile
    private var lockoutRetryAfterSec = 60L

    private var reconnectDelaySec = 2L
    private var reconnectTask: ScheduledFuture<*>? = null
    private var networkCallback: ConnectivityManager.NetworkCallback? = null

    fun start() {
        shouldRun = true
        reconnectDelaySec = 2L
        activeClient = this
        registerNetworkCallback()
        connect()
    }

    fun stop() {
        shouldRun = false
        isConnected = false
        unregisterNetworkCallback()
        if (activeClient === this) activeClient = null
        reconnectTask?.cancel(false)
        reconnectTask = null
        webSocket?.close(1000, "User stopped bridge")
        webSocket = null
        worker.shutdownNow()
        fastWorker.shutdownNow()
        scheduler.shutdownNow()
        client.dispatcher.executorService.shutdown()
        client.connectionPool.evictAll()
        BridgeConfig.connectionStatus = "Disconnected"
        BridgeConfig.log("Bridge stopped.")
    }

    private fun registerNetworkCallback() {
        try {
            val cm = context.getSystemService(Context.CONNECTIVITY_SERVICE) as ConnectivityManager
            val req = NetworkRequest.Builder()
                .addCapability(NetworkCapabilities.NET_CAPABILITY_INTERNET)
                .build()
            val cb = object : ConnectivityManager.NetworkCallback() {
                override fun onAvailable(network: Network) {
                    if (shouldRun && !isConnected && !scheduler.isShutdown) {
                        reconnectDelaySec = 2L
                        reconnectTask?.cancel(false)
                        reconnectTask = scheduler.schedule({ connect() }, 1L, TimeUnit.SECONDS)
                    }
                }
            }
            cm.registerNetworkCallback(req, cb)
            networkCallback = cb
        } catch (_: Exception) {
        }
    }

    private fun unregisterNetworkCallback() {
        try {
            val cb = networkCallback ?: return
            val cm = context.getSystemService(Context.CONNECTIVITY_SERVICE) as ConnectivityManager
            cm.unregisterNetworkCallback(cb)
        } catch (_: Exception) {
        }
        networkCallback = null
    }

    fun sendTwoFactorResponse(
        challengeId: String,
        decision: String,
        durationValue: Int? = null,
        durationUnit: String = ""
    ): Boolean {
        val ws = webSocket ?: return false
        return try {
            val payload = JSONObject().apply {
                put("type", "two_factor_response")
                put("challenge_id", challengeId)
                put("decision", decision)
                if (durationValue != null) put("duration_value", durationValue)
                if (durationUnit.isNotEmpty()) put("duration_unit", durationUnit)
            }
            ws.send(payload.toString())
        } catch (_: Exception) {
            false
        }
    }

    private fun connect() {
        if (!shouldRun) return
        val baseUrl = BridgeConfig.getServerUrl(context)
        val deviceSecret = BridgeConfig.getDeviceSecret(context)
        val deviceId = BridgeConfig.getDeviceId(context)
        val deviceName = BridgeConfig.getDeviceName(context)

        if (baseUrl.isBlank() || deviceSecret.isBlank()) {
            BridgeConfig.connectionStatus = "Device not paired"
            BridgeConfig.log("Cannot connect: Server URL or device credential is missing.")
            return
        }

        val wsBase = baseUrl
            .replaceFirst("^http://".toRegex(), "ws://")
            .replaceFirst("^https://".toRegex(), "wss://")
            .trimEnd('/')
        val httpBase = BridgeConfig.getHttpBaseUrl(context)

        BridgeConfig.connectionStatus = "Connecting..."
        BridgeConfig.log("Requesting single-use WebSocket ticket...")

        fastWorker.execute {
            if (!shouldRun) return@execute
            var wsTicket = ""
            var ticketLockedOutSec = 0L
            var ticketUnauthorized = false
            try {
                val ticketReq = Request.Builder()
                    .url("$httpBase/api/ws/ticket")
                    .header("Authorization", "Bearer $deviceSecret")
                    .header("X-Custroll-Device-Secret", deviceSecret)
                    .post(okhttp3.RequestBody.create(null, ByteArray(0)))
                    .build()
                client.newCall(ticketReq).execute().use { resp ->
                    if (resp.isSuccessful) {
                        val body = resp.body?.string() ?: "{}"
                        wsTicket = JSONObject(body).optString("ticket", "").trim()
                    } else if (resp.code == 429) {
                        val retryAfter = resp.header("Retry-After")?.trim()?.toLongOrNull() ?: 60L
                        ticketLockedOutSec = retryAfter.coerceIn(15L, 600L)
                    } else if (resp.code == 401) {
                        ticketUnauthorized = true
                    }
                }
            } catch (_: Exception) {
            }

            if (!shouldRun) return@execute
            if (ticketLockedOutSec > 0L) {
                lockedOutUntilMs = System.currentTimeMillis() + ticketLockedOutSec * 1000L
                lockoutRetryAfterSec = ticketLockedOutSec
                BridgeConfig.updateConnectionStatus("Locked out (retry in ${ticketLockedOutSec}s)")
                BridgeConfig.log("Locked out by server (HTTP 429). Backing off for ${ticketLockedOutSec}s...")
                scheduleReconnect(explicitDelaySec = ticketLockedOutSec)
                return@execute
            }
            if (ticketUnauthorized) {
                BridgeConfig.updateConnectionStatus("Invalid device credential")
                BridgeConfig.log("Device credential rejected (HTTP 401). Re-pair in Settings if revoked.")
                scheduleReconnect(explicitDelaySec = 30L)
                return@execute
            }

            val url = if (wsTicket.isNotEmpty()) {
                "$wsBase/ws/device?ticket=${URLEncoder.encode(wsTicket, "UTF-8")}&device_name=${URLEncoder.encode(deviceName, "UTF-8")}"
            } else {
                "$wsBase/ws/device?device_name=${URLEncoder.encode(deviceName, "UTF-8")}"
            }

            BridgeConfig.log("Connecting to $wsBase/ws/device ...")
            val reqBuilder = Request.Builder().url(url)
            if (wsTicket.isEmpty()) {
                reqBuilder.header("Authorization", "Bearer $deviceSecret")
                reqBuilder.header("X-Custroll-Device-Secret", deviceSecret)
            }
            openWebSocket(reqBuilder.build(), deviceName)
        }
    }

    private fun openWebSocket(req: Request, deviceName: String) {
        webSocket = client.newWebSocket(req, object : WebSocketListener() {
            override fun onOpen(ws: WebSocket, response: Response) {
                isConnected = true
                serverRestarting = false
                reconnectDelaySec = 2L
                BridgeConfig.updateConnectionStatus("Connected")
                BridgeConfig.log("Connected to bridge server.")

                val (w, h) = BridgeAccessibilityService.instance?.getScreenSize() ?: Pair(0, 0)
                val hello = JSONObject().apply {
                    put("type", "hello")
                    put("device_name", deviceName)
                    put("platform", "android")
                    put("android_version", Build.VERSION.RELEASE ?: Build.VERSION.SDK_INT.toString())
                    put("screen_width", w)
                    put("screen_height", h)
                }
                ws.send(hello.toString())
                AppSettingsManager.fetchSettings(context)
            }

            override fun onMessage(ws: WebSocket, text: String) {
                try {
                    val peek = JSONObject(text)
                    when (peek.optString("type")) {
                        "ping" -> {
                            ws.send(JSONObject().put("type", "pong").toString())
                            return
                        }
                        "two_factor_request" -> {
                            fastWorker.execute { TwoFactorManager.onRequestReceived(context, peek) }
                            return
                        }
                        "two_factor_cancel" -> {
                            val cid = peek.optString("challenge_id", "")
                            fastWorker.execute { TwoFactorManager.onCancelReceived(context, cid) }
                            return
                        }
                        "settings_updated" -> {
                            if (peek.has("auto_update_enabled")) {
                                BridgeConfig.setAutoUpdateEnabled(context, peek.optBoolean("auto_update_enabled", true))
                            }
                            if (peek.has("hide_sensitive")) {
                                BridgeConfig.setHideSensitiveEnabled(context, peek.optBoolean("hide_sensitive", true))
                            }
                            return
                        }
                        "server_restarting" -> {
                            val delayMs = peek.optLong("reconnect_delay_ms", 1500L).coerceIn(500L, 10000L)
                            serverRestarting = true
                            reconnectDelaySec = ((delayMs + 999L) / 1000L).coerceAtLeast(1L)
                            BridgeConfig.setAgentControlling(false)
                            BridgeConfig.updateConnectionStatus("Reconnecting (server update)...")
                            BridgeConfig.log("Server is updating and restarting — reconnecting automatically...")
                            return
                        }
                        "server_updated" -> {
                            val updateId = peek.optString("update_id", "").trim()
                            val version = peek.optString("version", "").trim()
                            val summary = peek.optString("summary", "Server updated.").trim()
                            if (updateId.isEmpty() || updateId != BridgeConfig.getLastSeenServerUpdateId(context)) {
                                if (updateId.isNotEmpty()) {
                                    BridgeConfig.setLastSeenServerUpdateId(context, updateId)
                                }
                                BridgeConfig.log("Server updated to v$version: $summary")
                                showServerUpdatedNotification(version, summary)
                            }
                            return
                        }
                        "auth_error" -> {
                            val errCode = peek.optString("code", "")
                            if (errCode == "locked_out") {
                                val retryAfter = peek.optLong("retry_after_seconds", 60L).coerceIn(15L, 600L)
                                lockedOutUntilMs = System.currentTimeMillis() + retryAfter * 1000L
                                lockoutRetryAfterSec = retryAfter
                                BridgeConfig.updateConnectionStatus("Locked out (retry in ${retryAfter}s)")
                                BridgeConfig.log(peek.optString("message", "Locked out by server."))
                            }
                            return
                        }
                        "agent_control_state" -> {
                            val active = peek.optBoolean("active", false)
                            val cmd = peek.optString("command", "")
                            val agent = peek.optString("agent_name", "")
                            val label = if (agent.isNotBlank()) "$agent ($cmd)" else cmd
                            BridgeConfig.setAgentControlling(active, label)
                            return
                        }
                    }
                } catch (_: Exception) {
                }
                worker.execute {
                    handleMessage(ws, text)
                }
            }

            override fun onClosing(ws: WebSocket, code: Int, reason: String) {
                ws.close(code, reason)
            }

            override fun onClosed(ws: WebSocket, code: Int, reason: String) {
                isConnected = false
                BridgeConfig.setAgentControlling(false)
                if (code == 4029 || System.currentTimeMillis() < lockedOutUntilMs) {
                    val waitSec = lockoutRetryAfterSec.coerceIn(15L, 600L)
                    BridgeConfig.updateConnectionStatus("Locked out (retry in ${waitSec}s)")
                    BridgeConfig.log("Locked out ($code $reason). Backing off for ${waitSec}s...")
                    scheduleReconnect(explicitDelaySec = waitSec)
                    return
                }
                if (code == 4003) {
                    shouldRun = false
                    BridgeConfig.isBridgeRunning = false
                    BridgeConfig.updateConnectionStatus("Device revoked — re-pair in Settings")
                    BridgeConfig.log("Device revoked by server ($code $reason). Auto-reconnect stopped; re-pair in Settings.")
                    return
                }
                if (serverRestarting || code == 1012) {
                    reconnectDelaySec = reconnectDelaySec.coerceAtMost(2L)
                    BridgeConfig.updateConnectionStatus("Reconnecting (server update)...")
                    BridgeConfig.log("Server restarted ($code $reason); reconnecting automatically...")
                } else {
                    BridgeConfig.updateConnectionStatus("Disconnected ($code)")
                    BridgeConfig.log("Closed: $code $reason")
                }
                scheduleReconnect()
            }

            override fun onFailure(ws: WebSocket, t: Throwable, response: Response?) {
                isConnected = false
                BridgeConfig.setAgentControlling(false)
                if (serverRestarting) {
                    reconnectDelaySec = reconnectDelaySec.coerceAtMost(2L)
                    BridgeConfig.updateConnectionStatus("Reconnecting (server update)...")
                    BridgeConfig.log("Waiting for server restart to finish...")
                } else {
                    BridgeConfig.updateConnectionStatus("Error: ${t.message}")
                    BridgeConfig.log("Connection error: ${t.message}")
                }
                scheduleReconnect()
            }
        })
    }

    private fun handleMessage(ws: WebSocket, raw: String) {
        try {
            val msg = JSONObject(raw)
            val type = msg.optString("type")
            if (type == "ping") {
                ws.send(JSONObject().put("type", "pong").toString())
                return
            }
            if (type != "command") return

            val reqId = msg.optString("id")
            val command = msg.optString("command")
            val params = msg.optJSONObject("params") ?: JSONObject()

            BridgeConfig.log("CMD: $command")
            AuditLogManager.appendLocal(context, command)
            val svc = BridgeAccessibilityService.instance
            val result = if (svc == null) {
                JSONObject().apply {
                    put("ok", false)
                    put("error", JSONObject().apply {
                        put("code", "service_disabled")
                        put("message", "Accessibility Service is NOT enabled on the Android device.")
                        put("hint", "Open Custroll on the phone and enable Custroll Control in Android Accessibility Settings.")
                    })
                }
            } else {
                svc.handleCommand(command, params)
            }
            result.put("id", reqId)
            ws.send(result.toString())
        } catch (e: Exception) {
            BridgeConfig.log("Message error: ${e.message}")
        }
    }

    private fun showServerUpdatedNotification(version: String, summary: String) {
        try {
            val mgr = context.getSystemService(NotificationManager::class.java) ?: return
            val channelId = "custroll_server_updates"
            val ch = NotificationChannel(
                channelId,
                "Server Updates",
                NotificationManager.IMPORTANCE_DEFAULT
            ).apply {
                description = "Notifications when your self-hosted Custroll server applies an update."
            }
            mgr.createNotificationChannel(ch)
            val openIntent = Intent(context, MainActivity::class.java).apply {
                flags = Intent.FLAG_ACTIVITY_NEW_TASK or Intent.FLAG_ACTIVITY_SINGLE_TOP
            }
            val pi = PendingIntent.getActivity(
                context,
                2009,
                openIntent,
                PendingIntent.FLAG_IMMUTABLE or PendingIntent.FLAG_UPDATE_CURRENT
            )
            val title = if (version.isNotBlank()) "Custroll Server Updated (v$version)" else "Custroll Server Updated"
            val notif = NotificationCompat.Builder(context, channelId)
                .setSmallIcon(android.R.drawable.stat_sys_download_done)
                .setContentTitle(title)
                .setContentText(summary)
                .setStyle(NotificationCompat.BigTextStyle().bigText(summary))
                .setAutoCancel(true)
                .setContentIntent(pi)
                .build()
            mgr.notify(2009, notif)
        } catch (_: Exception) {
        }
    }

    private fun scheduleReconnect(explicitDelaySec: Long? = null) {
        if (!shouldRun || scheduler.isShutdown) return
        reconnectTask?.cancel(false)
        val delay = explicitDelaySec ?: reconnectDelaySec
        if (explicitDelaySec == null) {
            reconnectDelaySec = (reconnectDelaySec * 2).coerceAtMost(15L)
        }
        BridgeConfig.log("Reconnecting in ${delay}s...")
        reconnectTask = scheduler.schedule({ connect() }, delay, TimeUnit.SECONDS)
    }
}
