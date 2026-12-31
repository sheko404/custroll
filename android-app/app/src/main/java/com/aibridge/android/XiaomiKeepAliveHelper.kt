package com.aibridge.android

import android.app.AlarmManager
import android.app.AppOpsManager
import android.app.PendingIntent
import android.content.ComponentName
import android.content.Context
import android.content.Intent
import android.net.Uri
import android.os.Build
import android.os.PowerManager
import android.os.Process
import android.os.SystemClock
import android.provider.Settings

data class XiaomiKeepAliveStatus(
    val isXiaomi: Boolean,
    val autostartAvailable: Boolean,
    val autostartEnabled: Boolean?, // null = unknown (ROM does not expose op 10008)
    val batterySaverAvailable: Boolean,
    val batteryUnrestricted: Boolean,
    val bgPopupAvailable: Boolean,
    val bgPopupEnabled: Boolean? // null = unknown (ROM does not expose op 10021)
) {
    val needsAutostart: Boolean get() = isXiaomi && autostartAvailable && autostartEnabled != true
    val needsBatterySaver: Boolean get() = isXiaomi && batterySaverAvailable && !batteryUnrestricted
    val needsBgPopup: Boolean get() = isXiaomi && bgPopupAvailable && bgPopupEnabled != true
    val hasAnyActionNeeded: Boolean get() = needsAutostart || needsBatterySaver || needsBgPopup
}

object XiaomiKeepAliveHelper {
    const val ACTION_WATCHDOG_CHECK = "com.aibridge.android.WATCHDOG_CHECK"
    private const val WATCHDOG_REQ_CODE = 4001
    private const val RESTART_REQ_CODE = 4002
    private const val WATCHDOG_INTERVAL_MS = 5L * 60L * 1000L // 5 minutes

    // MIUI / HyperOS hidden AppOps codes
    private const val MIUI_OP_AUTO_START = 10008
    private const val MIUI_OP_BACKGROUND_START_ACTIVITY = 10021

    fun isXiaomiDevice(): Boolean {
        val manu = (Build.MANUFACTURER ?: "").lowercase()
        val brand = (Build.BRAND ?: "").lowercase()
        if (manu.contains("xiaomi") || manu.contains("redmi") || manu.contains("poco") ||
            brand.contains("xiaomi") || brand.contains("redmi") || brand.contains("poco")
        ) {
            return true
        }
        return getMiuiVersionName().isNotEmpty()
    }

    fun getMiuiVersionName(): String {
        return try {
            val clazz = Class.forName("android.os.SystemProperties")
            val getMethod = clazz.getMethod("get", String::class.java, String::class.java)
            val miui = (getMethod.invoke(null, "ro.miui.ui.version.name", "") as? String)?.trim() ?: ""
            if (miui.isNotEmpty()) return miui
            (getMethod.invoke(null, "ro.mi.os.version.name", "") as? String)?.trim() ?: ""
        } catch (_: Exception) {
            ""
        }
    }

    fun checkStatus(ctx: Context): XiaomiKeepAliveStatus {
        val xiaomi = isXiaomiDevice()
        val pm = ctx.getSystemService(Context.POWER_SERVICE) as PowerManager
        val batteryUnrestricted = try {
            pm.isIgnoringBatteryOptimizations(ctx.packageName)
        } catch (_: Exception) {
            false
        }
        if (!xiaomi) {
            return XiaomiKeepAliveStatus(
                isXiaomi = false,
                autostartAvailable = false,
                autostartEnabled = null,
                batterySaverAvailable = false,
                batteryUnrestricted = batteryUnrestricted,
                bgPopupAvailable = false,
                bgPopupEnabled = null
            )
        }
        return XiaomiKeepAliveStatus(
            isXiaomi = true,
            autostartAvailable = findAutostartIntent(ctx) != null,
            autostartEnabled = checkMiuiAppOp(ctx, MIUI_OP_AUTO_START),
            batterySaverAvailable = findBatterySaverIntent(ctx) != null,
            batteryUnrestricted = batteryUnrestricted,
            bgPopupAvailable = findAppPermissionsIntent(ctx) != null,
            bgPopupEnabled = checkMiuiAppOp(ctx, MIUI_OP_BACKGROUND_START_ACTIVITY)
        )
    }

    private fun checkMiuiAppOp(ctx: Context, opCode: Int): Boolean? {
        return try {
            val mgr = ctx.getSystemService(Context.APP_OPS_SERVICE) as AppOpsManager
            val method = AppOpsManager::class.java.getMethod(
                "checkOpNoThrow",
                Int::class.javaPrimitiveType,
                Int::class.javaPrimitiveType,
                String::class.java
            )
            val mode = method.invoke(mgr, opCode, Process.myUid(), ctx.packageName) as Int
            mode == AppOpsManager.MODE_ALLOWED
        } catch (_: Exception) {
            null
        }
    }

    private fun findAutostartIntent(ctx: Context): Intent? {
        val candidates = listOf(
            Intent().setComponent(
                ComponentName(
                    "com.miui.securitycenter",
                    "com.miui.permcenter.autostart.AutoStartManagementActivity"
                )
            ),
            Intent().setComponent(
                ComponentName(
                    "com.miui.securitycenter",
                    "com.miui.permcenter.autostart.AutoStartDetailManagementActivity"
                )
            ),
            Intent().setComponent(
                ComponentName(
                    "com.miui.securitycenter",
                    "com.miui.securitycenter.MainActivity"
                )
            )
        )
        return candidates.firstOrNull { canResolve(ctx, it) }
    }

    private fun findBatterySaverIntent(ctx: Context): Intent? {
        val appLabel = try {
            ctx.applicationInfo.loadLabel(ctx.packageManager).toString()
        } catch (_: Exception) {
            "Custroll"
        }
        val miuiBatteryIntent = Intent().apply {
            component = ComponentName(
                "com.miui.powerkeeper",
                "com.miui.powerkeeper.ui.HiddenAppsConfigActivity"
            )
            putExtra("package_name", ctx.packageName)
            putExtra("package_label", appLabel)
        }
        return if (canResolve(ctx, miuiBatteryIntent)) miuiBatteryIntent else null
    }

    private fun findAppPermissionsIntent(ctx: Context): Intent? {
        val candidates = listOf(
            Intent("miui.intent.action.APP_PERM_EDITOR").apply {
                setClassName(
                    "com.miui.securitycenter",
                    "com.miui.permcenter.permissions.PermissionsEditorActivity"
                )
                putExtra("extra_pkgname", ctx.packageName)
            },
            Intent("miui.intent.action.APP_PERM_EDITOR").apply {
                putExtra("extra_pkgname", ctx.packageName)
            }
        )
        return candidates.firstOrNull { canResolve(ctx, it) }
    }

    private fun canResolve(ctx: Context, intent: Intent): Boolean {
        return try {
            intent.resolveActivity(ctx.packageManager) != null
        } catch (_: Exception) {
            false
        }
    }

    fun openAutostartSettings(ctx: Context): Boolean {
        val intent = findAutostartIntent(ctx)
        if (intent != null && tryStartActivity(ctx, intent)) return true
        return openAppDetailsSettings(ctx)
    }

    fun openBatterySaverSettings(ctx: Context): Boolean {
        val miui = findBatterySaverIntent(ctx)
        if (miui != null && tryStartActivity(ctx, miui)) return true

        val stdBatteryIntent = Intent(Settings.ACTION_REQUEST_IGNORE_BATTERY_OPTIMIZATIONS).apply {
            data = Uri.parse("package:${ctx.packageName}")
        }
        if (tryStartActivity(ctx, stdBatteryIntent)) return true

        return openAppDetailsSettings(ctx)
    }

    fun openAppPermissionsSettings(ctx: Context): Boolean {
        val miui = findAppPermissionsIntent(ctx)
        if (miui != null && tryStartActivity(ctx, miui)) return true
        return openAppDetailsSettings(ctx)
    }

    fun openAppDetailsSettings(ctx: Context): Boolean {
        val intent = Intent(Settings.ACTION_APPLICATION_DETAILS_SETTINGS).apply {
            data = Uri.parse("package:${ctx.packageName}")
        }
        return tryStartActivity(ctx, intent)
    }

    private fun tryStartActivity(ctx: Context, intent: Intent): Boolean {
        return try {
            intent.addFlags(Intent.FLAG_ACTIVITY_NEW_TASK)
            if (intent.resolveActivity(ctx.packageManager) != null) {
                ctx.startActivity(intent)
                true
            } else {
                false
            }
        } catch (_: Exception) {
            false
        }
    }

    fun scheduleWatchdog(ctx: Context) {
        try {
            val am = ctx.getSystemService(Context.ALARM_SERVICE) as AlarmManager
            val pi = watchdogPendingIntent(ctx)
            val triggerAt = SystemClock.elapsedRealtime() + WATCHDOG_INTERVAL_MS
            am.setAndAllowWhileIdle(AlarmManager.ELAPSED_REALTIME_WAKEUP, triggerAt, pi)
        } catch (_: Exception) {
        }
    }

    fun scheduleImmediateRestart(ctx: Context, delayMs: Long = 1500L) {
        try {
            val am = ctx.getSystemService(Context.ALARM_SERVICE) as AlarmManager
            val intent = Intent(ctx, BridgeRestartReceiver::class.java).apply {
                action = ACTION_WATCHDOG_CHECK
            }
            val pi = PendingIntent.getBroadcast(
                ctx,
                RESTART_REQ_CODE,
                intent,
                PendingIntent.FLAG_IMMUTABLE or PendingIntent.FLAG_UPDATE_CURRENT
            )
            val triggerAt = SystemClock.elapsedRealtime() + delayMs.coerceAtLeast(500L)
            am.setAndAllowWhileIdle(AlarmManager.ELAPSED_REALTIME_WAKEUP, triggerAt, pi)
        } catch (_: Exception) {
        }
    }

    fun cancelWatchdog(ctx: Context) {
        try {
            val am = ctx.getSystemService(Context.ALARM_SERVICE) as AlarmManager
            am.cancel(watchdogPendingIntent(ctx))
        } catch (_: Exception) {
        }
    }

    private fun watchdogPendingIntent(ctx: Context): PendingIntent {
        val intent = Intent(ctx, BridgeRestartReceiver::class.java).apply {
            action = ACTION_WATCHDOG_CHECK
        }
        return PendingIntent.getBroadcast(
            ctx,
            WATCHDOG_REQ_CODE,
            intent,
            PendingIntent.FLAG_IMMUTABLE or PendingIntent.FLAG_UPDATE_CURRENT
        )
    }
}
