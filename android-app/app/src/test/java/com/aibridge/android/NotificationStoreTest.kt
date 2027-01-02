package com.aibridge.android

import org.junit.Assert.assertEquals
import org.junit.Assert.assertNotNull
import org.junit.Assert.assertNull
import org.junit.Before
import org.junit.Test

class NotificationStoreTest {

    @Before
    fun setUp() {
        NotificationStore.hideSensitive = true
        NotificationStore.clearAll()
    }

    @Test
    fun recordToast_ignoresBlank_andCapsAt50NewestFirst() {
        assertNull(NotificationStore.recordToast("com.app", "   ", 1000L))
        for (i in 1..60) {
            NotificationStore.recordToast("com.app", "Toast #$i", 1000L + i)
        }
        val all = NotificationStore.queryToasts(limit = 50)
        assertEquals(50, all.size)
        assertEquals("Toast #60", all.first().text)
        assertEquals("Toast #11", all.last().text)
    }

    @Test
    fun recordNotification_deduplicatesWithin1500ms_andRedactsOtps() {
        val first = NotificationStore.recordNotification(
            packageName = "com.whatsapp",
            title = "Alice",
            text = "Meeting at 3pm",
            timestampMs = 5000L,
            source = "notification_listener",
            key = "k1"
        )
        assertNotNull(first)
        // Duplicate arriving 300ms later from accessibility event is collapsed
        NotificationStore.recordNotification(
            packageName = "com.whatsapp",
            title = "Alice",
            text = "Meeting at 3pm",
            timestampMs = 5300L,
            source = "accessibility_events"
        )
        // OTP-like notification MUST be redacted to placeholder
        val otpRec = NotificationStore.recordNotification(
            packageName = "com.google.android.apps.messaging",
            title = "Bank",
            text = "Your OTP code is 482910",
            timestampMs = 6500L,
            source = "notification_listener",
            key = "k_otp"
        )
        assertNotNull(otpRec)
        assertEquals(NotificationStore.OTP_PLACEHOLDER, otpRec!!.text)
        assertEquals(0, NotificationStore.queryNotifications(query = "482910").size)

        // Duolingo ("com.duolingo") MUST NOT be falsely matched by Duo Mobile authenticator rule
        val duoLingoRec = NotificationStore.recordNotification(
            packageName = "com.duolingo",
            title = "Duolingo",
            text = "Keep your 1000 day streak alive!",
            timestampMs = 6600L,
            source = "notification_listener",
            key = "k_duolingo"
        )
        assertNotNull(duoLingoRec)
        assertEquals("Keep your 1000 day streak alive!", duoLingoRec!!.text)

        // Real Duo Mobile ("com.duosecurity.duomobile") with digits MUST be redacted
        val duoSecRec = NotificationStore.recordNotification(
            packageName = "com.duosecurity.duomobile",
            title = "Duo Mobile",
            text = "123456",
            timestampMs = 6700L,
            source = "notification_listener",
            key = "k_duosec"
        )
        assertNotNull(duoSecRec)
        assertEquals(NotificationStore.OTP_PLACEHOLDER, duoSecRec!!.text)

        NotificationStore.recordNotification(
            packageName = "com.bank.app",
            title = "Alert",
            text = "Payment received",
            timestampMs = 7000L,
            source = "notification_listener",
            key = "k2"
        )

        assertEquals(5, NotificationStore.queryNotifications().size)
        val wa = NotificationStore.queryNotifications(pkgFilter = "whatsapp", query = "Meeting")
        assertEquals(1, wa.size)
        assertEquals("Alice", wa[0].title)

        // Wildcard '*' matches any notification newer than sinceMs
        val newer = NotificationStore.queryNotifications(sinceMs = 6800L, query = "*")
        assertEquals(1, newer.size)
        assertEquals("com.bank.app", newer[0].packageName)

        // Sensitive foreground detection for password managers & credential prompts
        org.junit.Assert.assertTrue(AccessibilityTreeParser.isSensitiveForeground("com.x8bit.bitwarden"))
        org.junit.Assert.assertTrue(AccessibilityTreeParser.isSensitiveForeground("com.android.credentialmanager"))
        org.junit.Assert.assertFalse(AccessibilityTreeParser.isSensitiveForeground("com.android.chrome", "News"))
    }

    @Test
    fun mergeActiveAndRecent_avoidsDuplicatesAndSortsNewestFirst() {
        NotificationStore.recordNotification("com.msg", "Old", "Hi", timestampMs = 1000L, key = "k_old")
        NotificationStore.recordNotification("com.msg", "Same", "Hello", timestampMs = 2000L, key = "k_same")

        val active = listOf(
            CapturedNotice(1L, "notification", "com.msg", "Same", "Hello", "", 2000L, "notification_listener", "k_same", false),
            CapturedNotice(2L, "notification", "com.msg", "Live", "New!", "", 3000L, "notification_listener", "k_live", false)
        )
        val merged = NotificationStore.mergeActiveAndRecent(active)
        assertEquals(3, merged.size)
        assertEquals("Live", merged[0].title)
        assertEquals("Same", merged[1].title)
        assertEquals("Old", merged[2].title)
    }

    @Test
    fun hideSensitiveToggle_allowsOtpWhenOff_andRedactsWhenOn() {
        val rawOtp = NotificationStore.recordNotification(
            packageName = "com.google.android.apps.messaging",
            title = "Bank",
            text = "Your OTP code is 773311",
            timestampMs = 8000L,
            key = "k_toggle",
            hideSensitive = false
        )
        assertNotNull(rawOtp)
        assertEquals("Your OTP code is 773311", rawOtp!!.text)
        assertEquals(1, NotificationStore.queryNotifications(query = "773311", hideSensitive = false).size)
        assertEquals(0, NotificationStore.queryNotifications(query = "773311", hideSensitive = true).size)
        assertEquals(
            NotificationStore.OTP_PLACEHOLDER,
            NotificationStore.queryNotifications(hideSensitive = true).first().text
        )
    }
}
