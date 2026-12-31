package com.aibridge.android

import android.app.Notification
import android.service.notification.NotificationListenerService
import android.service.notification.StatusBarNotification

class BridgeNotificationListenerService : NotificationListenerService() {

    companion object {
        @Volatile
        var instance: BridgeNotificationListenerService? = null

        fun isConnected(): Boolean = instance != null
    }

    override fun onListenerConnected() {
        super.onListenerConnected()
        instance = this
        BridgeConfig.log("Notification Listener connected.")
    }

    override fun onListenerDisconnected() {
        if (instance === this) instance = null
        BridgeConfig.log("Notification Listener disconnected.")
        super.onListenerDisconnected()
    }

    override fun onDestroy() {
        if (instance === this) instance = null
        super.onDestroy()
    }

    override fun onNotificationPosted(sbn: StatusBarNotification?) {
        if (sbn == null) return
        val rec = toCapturedNotice(sbn) ?: return
        NotificationStore.recordNotification(
            packageName = rec.packageName,
            title = rec.title,
            text = rec.text,
            subText = rec.subText,
            timestampMs = rec.timestampMs,
            source = "notification_listener",
            key = rec.key,
            ongoing = rec.ongoing
        )
    }

    fun getActiveNotices(): List<CapturedNotice> {
        val list = try {
            activeNotifications ?: emptyArray()
        } catch (_: Exception) {
            emptyArray()
        }
        return list.mapNotNull { toCapturedNotice(it) }
    }

    private fun toCapturedNotice(sbn: StatusBarNotification): CapturedNotice? {
        val extras = sbn.notification?.extras ?: return null
        val title = AccessibilityTreeParser.cleanText(extras.getCharSequence(Notification.EXTRA_TITLE))
        val bigText = AccessibilityTreeParser.cleanText(extras.getCharSequence(Notification.EXTRA_BIG_TEXT))
        val text = bigText.ifEmpty {
            AccessibilityTreeParser.cleanText(extras.getCharSequence(Notification.EXTRA_TEXT))
        }
        val subText = AccessibilityTreeParser.cleanText(extras.getCharSequence(Notification.EXTRA_SUB_TEXT))
        if (title.isEmpty() && text.isEmpty() && subText.isEmpty()) return null
        return CapturedNotice(
            id = sbn.id.toLong(),
            kind = "notification",
            packageName = sbn.packageName ?: "unknown",
            title = title,
            text = text,
            subText = subText,
            timestampMs = sbn.postTime,
            source = "notification_listener",
            key = sbn.key ?: "",
            ongoing = sbn.isOngoing
        )
    }
}
