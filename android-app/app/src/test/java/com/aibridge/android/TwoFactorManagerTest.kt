package com.aibridge.android

import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNotNull
import org.junit.Assert.assertTrue
import org.junit.Test

class TwoFactorManagerTest {

    @Test
    fun durationValidatorAcceptsValidUnitsAndRejectsInvalidInput() {
        val m = TwoFactorDurationValidator.validate("15", "Minutes")
        assertTrue(m.valid)
        assertEquals(15, m.value)
        assertEquals("minutes", m.unitKey)

        val h = TwoFactorDurationValidator.validate("2", "Hours")
        assertTrue(h.valid)
        assertEquals(2, h.value)
        assertEquals("hours", h.unitKey)

        val d = TwoFactorDurationValidator.validate("7", "Days")
        assertTrue(d.valid)
        assertEquals(7, d.value)
        assertEquals("days", d.unitKey)

        val w = TwoFactorDurationValidator.validate("4", "Weeks")
        assertTrue(w.valid)
        assertEquals(4, w.value)
        assertEquals("weeks", w.unitKey)

        assertFalse(TwoFactorDurationValidator.validate("", "Minutes").valid)
        assertFalse(TwoFactorDurationValidator.validate("0", "Minutes").valid)
        assertFalse(TwoFactorDurationValidator.validate("-5", "Hours").valid)
        assertFalse(TwoFactorDurationValidator.validate("abc", "Days").valid)
        assertFalse(TwoFactorDurationValidator.validate("400", "Days").valid)
        assertFalse(TwoFactorDurationValidator.validate("5", "Years").valid)
    }

    @Test
    fun requestRemainingSecondsCountsDownSafely() {
        val req = TwoFactorRequest(
            challengeId = "ch-123",
            clientIp = "203.0.113.10",
            location = "Tripoli, Libya",
            userAgent = "Agent/1.0",
            endpoint = "GET /api/screen",
            timestampSec = 1767196800L,
            timeoutSec = 60,
            receivedAtMs = 100_000L
        )
        assertNotNull(req)
        assertEquals(60, req.remainingSeconds(100_000L))
        assertEquals(45, req.remainingSeconds(115_000L))
        assertEquals(0, req.remainingSeconds(200_000L))
    }
}
