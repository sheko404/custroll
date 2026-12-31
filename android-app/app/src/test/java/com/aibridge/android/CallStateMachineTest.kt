package com.aibridge.android

import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNotNull
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Test

class CallStateMachineTest {

    @Test
    fun happyPath_ringingToAnsweredToPlayingToCompleted() {
        val spec = CallSpec(
            callId = "call-1",
            callerName = "Custroll Agent",
            message = "Your build finished!",
            startedAtMs = 1000L
        )
        val session = CallSession(spec)
        assertEquals(CallPhase.RINGING, session.currentPhase())
        assertFalse(session.isTerminal())
        assertEquals("tts", spec.playbackMode)

        assertTrue(session.answer(nowMs = 3500L))
        assertEquals(CallPhase.ANSWERED, session.currentPhase())
        assertFalse("Second answer must return false", session.answer(nowMs = 3600L))

        assertTrue(session.startPlaying())
        assertEquals(CallPhase.PLAYING, session.currentPhase())

        assertTrue(session.completePlayback(nowMs = 9000L))
        assertTrue(session.isTerminal())
        val out = session.snapshotOutcome(nowMs = 9500L)
        assertEquals("completed", out.statusName)
        assertTrue(out.answered)
        assertEquals(2500L, out.ringDurationMs)
        assertEquals(8000L, out.totalDurationMs)
    }

    @Test
    fun declineAndMissedAndCancel_areTerminalAndRejectLaterAnswer() {
        val sDecline = CallSession(CallSpec("c2", "Agent", "Hi", audioPath = "/tmp/a.mp3", startedAtMs = 100L))
        assertEquals("audio", sDecline.spec.playbackMode)
        assertTrue(sDecline.decline(nowMs = 600L))
        assertFalse(sDecline.answer(nowMs = 700L))
        val o1 = sDecline.snapshotOutcome()
        assertEquals("declined", o1.statusName)
        assertFalse(o1.answered)
        assertEquals(500L, o1.ringDurationMs)

        val sMiss = CallSession(CallSpec("c3", "Agent", "Hi", startedAtMs = 100L))
        assertTrue(sMiss.markMissed(nowMs = 35100L))
        assertFalse(sMiss.answer(nowMs = 36000L))
        assertEquals("missed", sMiss.snapshotOutcome().statusName)

        val sCancel = CallSession(CallSpec("c4", "Agent", "Hi", startedAtMs = 100L))
        assertTrue(sCancel.cancel(nowMs = 500L))
        assertFalse(sCancel.answer(nowMs = 600L))
        assertEquals("cancelled", sCancel.snapshotOutcome().statusName)
    }

    @Test
    fun hangUpDuringPlayback_recordsAnsweredTrueAndHungUp() {
        val s = CallSession(CallSpec("c5", "Agent", "Long report", startedAtMs = 1000L))
        assertTrue(s.answer(nowMs = 2000L))
        assertTrue(s.startPlaying())
        assertTrue(s.hangUp(nowMs = 4500L))
        val out = s.snapshotOutcome()
        assertEquals("hung_up", out.statusName)
        assertTrue(out.answered)
        assertEquals(1000L, out.ringDurationMs)
        assertEquals(3500L, out.totalDurationMs)
    }

    @Test
    fun validator_requiresMessageOrAudio() {
        assertNotNull(CallValidator.validate("", ""))
        assertNotNull(CallValidator.validate("   ", "   "))
        assertNull(CallValidator.validate("Hello!", ""))
        assertNull(CallValidator.validate("", "https://example.com/a.mp3"))
    }
}
