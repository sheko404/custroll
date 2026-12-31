package com.aibridge.android

import android.content.Context
import android.net.ConnectivityManager
import android.net.Network
import android.net.NetworkCapabilities
import android.net.NetworkRequest
import android.os.Build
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

    fun sendTwoFactorSetting(enabled: Boolean): Boolean {
        val ws = webSocket ?: return false
        return try {
            val payload = JSONObject().apply {
                put("type", "set_2fa")
                put("enabled", enabled)
            }
            ws.send(payload.toString())
        } catch (_: Exception) {
            false
        }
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
        val token = BridgeConfig.getToken(context)
        val deviceId = BridgeConfig.getDeviceId(context)
        val deviceName = BridgeConfig.getDeviceName(context)

        if (baseUrl.isBlank() || token.isBlank()) {
            BridgeConfig.connectionStatus = "Missing URL or Token"
            BridgeConfig.log("Cannot connect: Server URL or Token is empty.")
            return
        }

        val wsBase = baseUrl
            .replaceFirst("^http://".toRegex(), "ws://")
            .replaceFirst("^https://".toRegex(), "wss://")
            .trimEnd('/')

        val url = "$wsBase/ws/device" +
            "?device_id=${URLEncoder.encode(deviceId, "UTF-8")}" +
            "&device_name=${URLEncoder.encode(deviceName, "UTF-8")}" +
            "&token=${URLEncoder.encode(token, "UTF-8")}"

        BridgeConfig.connectionStatus = "Connecting..."
        BridgeConfig.log("Connecting to $wsBase/ws/device ...")

        val req = Request.Builder()
            .url(url)
            .header("Authorization", "Bearer $token")
            .build()

        webSocket = client.newWebSocket(req, object : WebSocketListener() {
            override fun onOpen(ws: WebSocket, response: Response) {
                isConnected = true
                serverRestarting = false
                reconnectDelaySec = 2L
                BridgeConfig.connectionStatus = "Connected"
                BridgeConfig.log("Connected to bridge server.")

                val (w, h) = BridgeAccessibilityService.instance?.getScreenSize() ?: Pair(0, 0)
                val hello = JSONObject().apply {
                    put("type", "hello")
                    put("device_name", deviceName)
                    put("platform", "android")
                    put("two_factor_enabled", BridgeConfig.isTwoFactorEnabled(context))
                    put("android_version", Build.VERSION.RELEASE ?: Build.VERSION.SDK_INT.toString())
                    put("screen_width", w)
                    put("screen_height", h)
                }
                ws.send(hello.toString())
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
                        "server_restarting" -> {
                            val delayMs = peek.optLong("reconnect_delay_ms", 1500L).coerceIn(500L, 10000L)
                            serverRestarting = true
                            reconnectDelaySec = ((delayMs + 999L) / 1000L).coerceAtLeast(1L)
                            BridgeConfig.connectionStatus = "Reconnecting (server update)..."
                            BridgeConfig.log("Server is updating and restarting — reconnecting automatically...")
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
                if (serverRestarting || code == 1012) {
                    reconnectDelaySec = reconnectDelaySec.coerceAtMost(2L)
                    BridgeConfig.connectionStatus = "Reconnecting (server update)..."
                    BridgeConfig.log("Server restarted ($code $reason); reconnecting automatically...")
                } else {
                    BridgeConfig.connectionStatus = "Disconnected ($code)"
                    BridgeConfig.log("Closed: $code $reason")
                }
                scheduleReconnect()
            }

            override fun onFailure(ws: WebSocket, t: Throwable, response: Response?) {
                isConnected = false
                if (serverRestarting) {
                    reconnectDelaySec = reconnectDelaySec.coerceAtMost(2L)
                    BridgeConfig.connectionStatus = "Reconnecting (server update)..."
                    BridgeConfig.log("Waiting for server restart to finish...")
                } else {
                    BridgeConfig.connectionStatus = "Error: ${t.message}"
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

    private fun scheduleReconnect() {
        if (!shouldRun || scheduler.isShutdown) return
        reconnectTask?.cancel(false)
        val delay = reconnectDelaySec
        reconnectDelaySec = (reconnectDelaySec * 2).coerceAtMost(15L)
        BridgeConfig.log("Reconnecting in ${delay}s...")
        reconnectTask = scheduler.schedule({ connect() }, delay, TimeUnit.SECONDS)
    }
}
