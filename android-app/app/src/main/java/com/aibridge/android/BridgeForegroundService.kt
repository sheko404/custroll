package com.aibridge.android

import android.app.Notification
import android.app.NotificationChannel
import android.app.NotificationManager
import android.app.PendingIntent
import android.app.Service
import android.content.Context
import android.content.Intent
import android.content.pm.ServiceInfo
import android.os.Build
import android.os.IBinder
import android.os.PowerManager
import androidx.core.app.NotificationCompat
import java.util.concurrent.Executors
import java.util.concurrent.ScheduledFuture
import java.util.concurrent.TimeUnit

class BridgeForegroundService : Service() {

    companion object {
        private const val CHANNEL_ID = "android_ai_bridge_channel"
        private const val NOTIF_ID = 1001
        const val ACTION_START = "com.aibridge.android.START"
        const val ACTION_STOP = "com.aibridge.android.STOP"
    }

    private var wsClient: BridgeWebSocketClient? = null
    private var wakeLock: PowerManager.WakeLock? = null
    private val updateScheduler = Executors.newSingleThreadScheduledExecutor()
    private var updateTask: ScheduledFuture<*>? = null
    private val statusListener: () -> Unit = {
        updateForegroundNotification()
    }

    override fun onCreate() {
        super.onCreate()
        createChannel()
        BridgeConfig.addListener(statusListener)
    }

    override fun onStartCommand(intent: Intent?, flags: Int, startId: Int): Int {
        if (intent?.action == ACTION_STOP) {
            BridgeConfig.setWantConnected(this, false)
            BridgeConfig.setAgentControlling(false)
            XiaomiKeepAliveHelper.cancelWatchdog(this)
            BridgeConfig.isBridgeRunning = false
            BridgeConfig.removeListener(statusListener)
            updateTask?.cancel(false)
            wsClient?.stop()
            wsClient = null
            releaseWakeLock()
            stopForeground(STOP_FOREGROUND_REMOVE)
            stopSelf()
            BridgeConfig.notifyListeners()
            return START_NOT_STICKY
        }

        BridgeConfig.setWantConnected(this, true)
        BridgeConfig.isBridgeRunning = true
        startForegroundCompat(buildNotification())
        acquireWakeLock()
        XiaomiKeepAliveHelper.scheduleWatchdog(this)

        wsClient?.stop()
        wsClient = BridgeWebSocketClient(this).also { it.start() }

        updateTask?.cancel(false)
        updateTask = updateScheduler.scheduleAtFixedRate(
            { UpdateChecker.checkAndNotify(this) },
            10L,
            1800L,
            TimeUnit.SECONDS
        )

        BridgeConfig.notifyListeners()
        return START_STICKY
    }

    override fun onTaskRemoved(rootIntent: Intent?) {
        // Xiaomi MIUI / HyperOS fires onTaskRemoved when recents are cleared.
        // Schedule an immediate AlarmManager revive if the user wants Custroll connected.
        if (BridgeConfig.isWantConnected(this)) {
            XiaomiKeepAliveHelper.scheduleImmediateRestart(this, 1500L)
        }
        super.onTaskRemoved(rootIntent)
    }

    override fun onDestroy() {
        val shouldRevive = BridgeConfig.isWantConnected(this)
        BridgeConfig.removeListener(statusListener)
        BridgeConfig.setAgentControlling(false)
        BridgeConfig.isBridgeRunning = false
        updateTask?.cancel(false)
        updateScheduler.shutdownNow()
        wsClient?.stop()
        wsClient = null
        releaseWakeLock()
        BridgeConfig.notifyListeners()
        if (shouldRevive) {
            XiaomiKeepAliveHelper.scheduleImmediateRestart(this, 2000L)
        }
        super.onDestroy()
    }

    override fun onBind(intent: Intent?): IBinder? = null

    private fun startForegroundCompat(notification: Notification) {
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.UPSIDE_DOWN_CAKE) {
            startForeground(NOTIF_ID, notification, ServiceInfo.FOREGROUND_SERVICE_TYPE_SPECIAL_USE)
        } else {
            startForeground(NOTIF_ID, notification)
        }
    }

    private fun acquireWakeLock() {
        try {
            if (wakeLock == null) {
                val pm = getSystemService(Context.POWER_SERVICE) as PowerManager
                wakeLock = pm.newWakeLock(PowerManager.PARTIAL_WAKE_LOCK, "Custroll::BridgeKeepAlive").apply {
                    setReferenceCounted(false)
                }
            }
            if (wakeLock?.isHeld == false) {
                wakeLock?.acquire()
            }
        } catch (_: Exception) {
        }
    }

    private fun releaseWakeLock() {
        try {
            if (wakeLock?.isHeld == true) {
                wakeLock?.release()
            }
        } catch (_: Exception) {
        }
        wakeLock = null
    }

    private fun createChannel() {
        val mgr = getSystemService(NotificationManager::class.java)
        val channel = NotificationChannel(
            CHANNEL_ID,
            "Custroll",
            NotificationManager.IMPORTANCE_LOW
        ).apply {
            description = "Keeps the Android AI Bridge WebSocket connection alive."
        }
        mgr.createNotificationChannel(channel)
    }

    private fun updateForegroundNotification() {
        if (!BridgeConfig.isBridgeRunning) return
        try {
            val mgr = getSystemService(NotificationManager::class.java)
            mgr.notify(NOTIF_ID, buildNotification())
        } catch (_: Exception) {
        }
    }

    private fun buildNotification(): Notification {
        val openIntent = Intent(this, MainActivity::class.java)
        val pending = PendingIntent.getActivity(
            this,
            0,
            openIntent,
            PendingIntent.FLAG_IMMUTABLE or PendingIntent.FLAG_UPDATE_CURRENT
        )
        val stopIntent = Intent(this, BridgeForegroundService::class.java).apply {
            action = ACTION_STOP
        }
        val stopPending = PendingIntent.getService(
            this,
            1,
            stopIntent,
            PendingIntent.FLAG_IMMUTABLE or PendingIntent.FLAG_UPDATE_CURRENT
        )
        val status = BridgeConfig.connectionStatus
        val controlling = BridgeConfig.isAgentControlling
        val title = when {
            controlling -> "Custroll — Agent Is Controlling Now"
            status.startsWith("Connected", ignoreCase = true) -> "Custroll Active — Connected"
            status.startsWith("Reconnecting", ignoreCase = true) -> "Custroll — Reconnecting"
            status.startsWith("Connecting", ignoreCase = true) -> "Custroll — Connecting"
            else -> "Custroll — $status"
        }
        val body = when {
            controlling -> {
                val detail = BridgeConfig.activeControlLabel.ifBlank { "Executing command" }
                "$detail • Tap Disconnect to stop immediately"
            }
            status.startsWith("Connected", ignoreCase = true) -> "Connected to ${BridgeConfig.getHttpBaseUrl(this)}"
            else -> status
        }
        return NotificationCompat.Builder(this, CHANNEL_ID)
            .setContentTitle(title)
            .setContentText(body)
            .setSmallIcon(if (controlling) android.R.drawable.ic_media_play else android.R.drawable.stat_sys_data_bluetooth)
            .setContentIntent(pending)
            .addAction(android.R.drawable.ic_menu_close_clear_cancel, "Disconnect", stopPending)
            .setOngoing(true)
            .setOnlyAlertOnce(!controlling)
            .build()
    }
}
