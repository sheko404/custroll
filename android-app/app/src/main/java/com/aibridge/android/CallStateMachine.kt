package com.aibridge.android

enum class CallPhase {
    RINGING,
    ANSWERED,
    PLAYING,
    COMPLETED,
    DECLINED,
    MISSED,
    HUNG_UP,
    CANCELLED,
    ERROR
}

data class CallSpec(
    val callId: String,
    val callerName: String,
    val message: String,
    val audioPath: String = "",
    val language: String = "",
    val speechRate: Float = 1.0f,
    val ringTimeoutMs: Long = 35_000L,
    val autoHangUpAfterAudio: Boolean = true,
    val startedAtMs: Long = System.currentTimeMillis()
) {
    val playbackMode: String
        get() = if (audioPath.isNotEmpty()) "audio" else "tts"
}

data class CallOutcome(
    val callId: String,
    val callerName: String,
    val phase: CallPhase,
    val answered: Boolean,
    val playbackMode: String,
    val ringDurationMs: Long,
    val totalDurationMs: Long,
    val errorMessage: String = ""
) {
    val statusName: String
        get() = phase.name.lowercase()
}

/**
 * Pure-Kotlin state machine governing a single active incoming agent call.
 * Thread-safe and zero Android framework dependencies so every transition can
 * be exhaustively unit-tested on JVM.
 */
class CallSession(val spec: CallSpec) {
    private val lock = Any()
    private var phase: CallPhase = CallPhase.RINGING
    private var answeredAtMs: Long = 0L
    private var endedAtMs: Long = 0L
    private var errorMsg: String = ""

    fun currentPhase(): CallPhase = synchronized(lock) { phase }

    fun isTerminal(): Boolean = synchronized(lock) {
        phase in setOf(
            CallPhase.COMPLETED,
            CallPhase.DECLINED,
            CallPhase.MISSED,
            CallPhase.HUNG_UP,
            CallPhase.CANCELLED,
            CallPhase.ERROR
        )
    }

    fun answer(nowMs: Long = System.currentTimeMillis()): Boolean = synchronized(lock) {
        if (phase != CallPhase.RINGING) return false
        phase = CallPhase.ANSWERED
        answeredAtMs = nowMs
        true
    }

    fun startPlaying(): Boolean = synchronized(lock) {
        if (phase != CallPhase.ANSWERED && phase != CallPhase.PLAYING) return false
        phase = CallPhase.PLAYING
        true
    }

    fun decline(nowMs: Long = System.currentTimeMillis()): Boolean = synchronized(lock) {
        if (phase != CallPhase.RINGING) return false
        phase = CallPhase.DECLINED
        endedAtMs = nowMs
        true
    }

    fun markMissed(nowMs: Long = System.currentTimeMillis()): Boolean = synchronized(lock) {
        if (phase != CallPhase.RINGING) return false
        phase = CallPhase.MISSED
        endedAtMs = nowMs
        true
    }

    fun hangUp(nowMs: Long = System.currentTimeMillis()): Boolean = synchronized(lock) {
        if (isTerminal()) return false
        phase = if (phase == CallPhase.RINGING) CallPhase.DECLINED else CallPhase.HUNG_UP
        endedAtMs = nowMs
        true
    }

    fun completePlayback(nowMs: Long = System.currentTimeMillis()): Boolean = synchronized(lock) {
        if (phase != CallPhase.ANSWERED && phase != CallPhase.PLAYING) return false
        phase = CallPhase.COMPLETED
        endedAtMs = nowMs
        true
    }

    fun cancel(nowMs: Long = System.currentTimeMillis()): Boolean = synchronized(lock) {
        if (isTerminal()) return false
        phase = CallPhase.CANCELLED
        endedAtMs = nowMs
        true
    }

    fun fail(msg: String, nowMs: Long = System.currentTimeMillis()): Boolean = synchronized(lock) {
        if (isTerminal()) return false
        phase = CallPhase.ERROR
        errorMsg = msg
        endedAtMs = nowMs
        true
    }

    fun snapshotOutcome(nowMs: Long = System.currentTimeMillis()): CallOutcome = synchronized(lock) {
        val end = if (endedAtMs > 0L) endedAtMs else nowMs
        val answered = answeredAtMs > 0L
        val ringDur = if (answered) {
            (answeredAtMs - spec.startedAtMs).coerceAtLeast(0L)
        } else {
            (end - spec.startedAtMs).coerceAtLeast(0L)
        }
        val totalDur = (end - spec.startedAtMs).coerceAtLeast(0L)
        CallOutcome(
            callId = spec.callId,
            callerName = spec.callerName,
            phase = phase,
            answered = answered,
            playbackMode = spec.playbackMode,
            ringDurationMs = ringDur,
            totalDurationMs = totalDur,
            errorMessage = errorMsg
        )
    }
}

object CallValidator {
    fun validate(message: String, audioUrl: String): String? {
        if (message.trim().isEmpty() && audioUrl.trim().isEmpty()) {
            return "Provide either 'message' (spoken via TTS) or audio ('audio_base64', 'audio_url', or file upload)."
        }
        return null
    }
}
