package com.aibridge.android

import org.junit.Assert.assertEquals
import org.junit.Assert.assertNotNull
import org.junit.Assert.assertNull
import org.junit.Before
import org.junit.Test

class NotificationStoreTest {

    @Before
    fun setUp() {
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
    fun recordNotification_deduplicatesWithin1500ms_andFiltersCleanly() {
        val first = NotificationStore.recordNotification(
            packageName = "com.whatsapp",
            title = "Alice",
            text = "Your OTP code is 482910",
            timestampMs = 5000L,
            source = "notification_listener",
            key = "k1"
        )
        assertNotNull(first)
        // Duplicate arriving 300ms later from accessibility event is collapsed
        NotificationStore.recordNotification(
            packageName = "com.whatsapp",
            title = "Alice",
            text = "Your OTP code is 482910",
            timestampMs = 5300L,
            source = "accessibility_events"
        )
        NotificationStore.recordNotification(
            packageName = "com.bank.app",
            title = "Alert",
            text = "Payment received",
            timestampMs = 7000L,
            source = "notification_listener",
            key = "k2"
        )

        assertEquals(2, NotificationStore.queryNotifications().size)
        val otp = NotificationStore.queryNotifications(pkgFilter = "whatsapp", query = "482910")
        assertEquals(1, otp.size)
        assertEquals("Alice", otp[0].title)

        // Wildcard '*' matches any notification newer than sinceMs
        val newer = NotificationStore.queryNotifications(sinceMs = 6000L, query = "*")
        assertEquals(1, newer.size)
        assertEquals("com.bank.app", newer[0].packageName)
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
}
