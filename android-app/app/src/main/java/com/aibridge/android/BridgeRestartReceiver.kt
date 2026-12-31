package com.aibridge.android

import android.content.BroadcastReceiver
import android.content.Context
import android.content.Intent
import androidx.core.content.ContextCompat

class BridgeRestartReceiver : BroadcastReceiver() {
    override fun onReceive(context: Context, intent: Intent?) {
        val action = intent?.action ?: return
        if (action != Intent.ACTION_BOOT_COMPLETED &&
            action != Intent.ACTION_LOCKED_BOOT_COMPLETED &&
            action != Intent.ACTION_MY_PACKAGE_REPLACED &&
            action != XiaomiKeepAliveHelper.ACTION_WATCHDOG_CHECK
        ) {
            return
        }

        if (!BridgeConfig.isWantConnected(context) || BridgeConfig.getToken(context).isBlank()) {
            XiaomiKeepAliveHelper.cancelWatchdog(context)
            return
        }

        // Keep the periodic Doze-safe watchdog alive
        XiaomiKeepAliveHelper.scheduleWatchdog(context)

        if (!BridgeConfig.isBridgeRunning) {
            try {
                val svcIntent = Intent(context, BridgeForegroundService::class.java).apply {
                    this.action = BridgeForegroundService.ACTION_START
                }
                ContextCompat.startForegroundService(context, svcIntent)
                BridgeConfig.log("Watchdog revived Custroll bridge ($action).")
            } catch (e: Exception) {
                BridgeConfig.log("Watchdog restart failed: ${e.message}")
            }
        }
    }
}
