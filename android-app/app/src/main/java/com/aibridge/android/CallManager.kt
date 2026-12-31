package com.aibridge.android

import android.app.NotificationChannel
import android.app.NotificationManager
import android.app.PendingIntent
import android.content.Context
import android.content.Intent
import android.media.AudioAttributes
import android.media.AudioManager
import android.media.MediaPlayer
import android.media.RingtoneManager
import android.os.Build
import android.os.Handler
import android.os.Looper
import android.os.VibrationEffect
import android.os.Vibrator
import android.os.VibratorManager
import android.speech.tts.TextToSpeech
import android.speech.tts.UtteranceProgressListener
import androidx.core.app.NotificationCompat
import java.io.File
import java.util.Locale
import java.util.concurrent.CopyOnWriteArrayList
import java.util.concurrent.CountDownLatch
import java.util.concurrent.TimeUnit

object CallManager {
    private const val CHANNEL_ID = "custroll_incoming_call_channel"
    private const val NOTIF_ID = 3003

    const val EXTRA_CALL_ID = "extra_call_id"
    const val EXTRA_ACTION = "extra_call_action"
    const val ACTION_SHOW = "show"
    const val ACTION_ANSWER = "answer"
    const val ACTION_DECLINE = "decline"

    private val mainHandler = Handler(Looper.getMainLooper())
    private val listeners = CopyOnWriteArrayList<(CallSession?) -> Unit>()

    @Volatile
    private var activeSession: CallSession? = null

    @Volatile
    private var activeLatch: CountDownLatch? = null

    @Volatile
    private var ringPlayer: MediaPlayer? = null

    @Volatile
    private var audioPlayer: MediaPlayer? = null

    @Volatile
    private var tts: TextToSpeech? = null

    @Volatile
    private var ringTimeoutRunnable: Runnable? = null

    @Volatile
    private var appContext: Context? = null

    fun addListener(l: (CallSession?) -> Unit) {
        listeners.add(l)
    }

    fun removeListener(l: (CallSession?) -> Unit) {
        listeners.remove(l)
    }

    private fun notifyListeners() {
        val s = activeSession
        mainHandler.post {
            for (l in listeners) {
                try { l(s) } catch (_: Exception) {}
            }
        }
    }

    fun getActiveSession(): CallSession? = activeSession

    fun startIncomingCall(context: Context, spec: CallSpec): Pair<CallSession?, CountDownLatch?> {
        val ctx = context.applicationContext
        appContext = ctx
        synchronized(this) {
            val existing = activeSession
            if (existing != null && !existing.isTerminal()) {
                return Pair(null, null)
            }
            val session = CallSession(spec)
            val latch = CountDownLatch(1)
            activeSession = session
            activeLatch = latch

            startRinging(ctx)
            showIncomingCallNotification(ctx, spec)
            launchCallActivity(ctx, spec.callId, ACTION_SHOW)

            val timeoutRun = Runnable {
                val cur = activeSession
                if (cur != null && cur.spec.callId == spec.callId && cur.markMissed()) {
                    BridgeConfig.log("Agent call missed: ${spec.callerName}")
                    cleanupMediaAndNotification(ctx, spec.audioPath)
                    notifyListeners()
                    activeLatch?.countDown()
                }
            }
            ringTimeoutRunnable = timeoutRun
            mainHandler.postDelayed(timeoutRun, spec.ringTimeoutMs)
            notifyListeners()
            return Pair(session, latch)
        }
    }

    fun answerCall(context: Context, callId: String? = null): Boolean {
        val ctx = context.applicationContext
        appContext = ctx
        val session = activeSession ?: return false
        if (callId != null && session.spec.callId != callId) return false
        if (!session.answer()) return false

        cancelRingTimeout()
        stopRinging(ctx)
        dismissNotification(ctx)
        BridgeConfig.log("Agent call answered: ${session.spec.callerName}")
        notifyListeners()
        playCallContent(ctx, session)
        return true
    }

    fun replayCurrentAudio(context: Context) {
        val ctx = context.applicationContext
        val session = activeSession ?: return
        if (session.isTerminal()) return
        stopPlayback()
        playCallContent(ctx, session)
    }

    fun declineCall(context: Context, callId: String? = null): Boolean {
        val ctx = context.applicationContext
        val session = activeSession ?: return false
        if (callId != null && session.spec.callId != callId) return false
        if (!session.decline()) return false

        cancelRingTimeout()
        cleanupMediaAndNotification(ctx, session.spec.audioPath)
        BridgeConfig.log("Agent call declined: ${session.spec.callerName}")
        notifyListeners()
        activeLatch?.countDown()
        return true
    }

    fun hangUpCall(context: Context, callId: String? = null): Boolean {
        val ctx = context.applicationContext
        val session = activeSession ?: return false
        if (callId != null && session.spec.callId != callId) return false
        if (!session.hangUp()) return false

        cancelRingTimeout()
        cleanupMediaAndNotification(ctx, session.spec.audioPath)
        BridgeConfig.log("Agent call ended by user: ${session.spec.callerName}")
        notifyListeners()
        activeLatch?.countDown()
        return true
    }

    fun cancelCall(context: Context, callId: String? = null): Boolean {
        val ctx = context.applicationContext
        val session = activeSession ?: return false
        if (callId != null && callId.isNotEmpty() && session.spec.callId != callId) return false
        if (!session.cancel()) return false

        cancelRingTimeout()
        cleanupMediaAndNotification(ctx, session.spec.audioPath)
        BridgeConfig.log("Agent call cancelled: ${session.spec.callerName}")
        notifyListeners()
        activeLatch?.countDown()
        return true
    }

    private fun playCallContent(ctx: Context, session: CallSession) {
        session.startPlaying()
        notifyListeners()
        val audioPath = session.spec.audioPath
        if (audioPath.isNotEmpty() && File(audioPath).exists()) {
            try {
                playAudioFile(ctx, session, audioPath)
                return
            } catch (e: Exception) {
                BridgeConfig.log("Call audio playback error, falling back to TTS: ${e.message}")
            }
        }
        if (session.spec.message.isNotEmpty()) {
            speakMessage(ctx, session)
        } else {
            finishPlayback(ctx, session)
        }
    }

    private fun playAudioFile(ctx: Context, session: CallSession, path: String) {
        stopPlayback()
        val mp = MediaPlayer().apply {
            setAudioAttributes(
                AudioAttributes.Builder()
                    .setUsage(AudioAttributes.USAGE_MEDIA)
                    .setContentType(AudioAttributes.CONTENT_TYPE_SPEECH)
                    .build()
            )
            setDataSource(path)
            setOnCompletionListener {
                finishPlayback(ctx, session)
            }
            setOnErrorListener { _, what, extra ->
                BridgeConfig.log("MediaPlayer error $what/$extra")
                if (session.spec.message.isNotEmpty()) {
                    speakMessage(ctx, session)
                } else {
                    session.fail("Audio playback error ($what/$extra)")
                    cleanupMediaAndNotification(ctx, session.spec.audioPath)
                    notifyListeners()
                    activeLatch?.countDown()
                }
                true
            }
            prepare()
            start()
        }
        audioPlayer = mp
    }

    private fun speakMessage(ctx: Context, session: CallSession) {
        stopPlayback()
        var engine: TextToSpeech? = null
        engine = TextToSpeech(ctx) { status ->
            if (status != TextToSpeech.SUCCESS) {
                session.fail("Android TextToSpeech initialization failed ($status).")
                cleanupMediaAndNotification(ctx, session.spec.audioPath)
                notifyListeners()
                activeLatch?.countDown()
                return@TextToSpeech
            }
            val t = engine ?: return@TextToSpeech
            try {
                if (session.spec.language.isNotEmpty()) {
                    val loc = Locale.forLanguageTag(session.spec.language)
                    t.language = loc
                }
                t.setSpeechRate(session.spec.speechRate.coerceIn(0.5f, 2.0f))
                t.setAudioAttributes(
                    AudioAttributes.Builder()
                        .setUsage(AudioAttributes.USAGE_MEDIA)
                        .setContentType(AudioAttributes.CONTENT_TYPE_SPEECH)
                        .build()
                )
                t.setOnUtteranceProgressListener(object : UtteranceProgressListener() {
                    override fun onStart(utteranceId: String?) {}
                    override fun onDone(utteranceId: String?) {
                        finishPlayback(ctx, session)
                    }
                    @Deprecated("Deprecated in Java")
                    override fun onError(utteranceId: String?) {
                        session.fail("TTS playback error")
                        cleanupMediaAndNotification(ctx, session.spec.audioPath)
                        notifyListeners()
                        activeLatch?.countDown()
                    }
                })
                t.speak(session.spec.message, TextToSpeech.QUEUE_FLUSH, null, session.spec.callId)
            } catch (e: Exception) {
                session.fail("TTS exception: ${e.message}")
                cleanupMediaAndNotification(ctx, session.spec.audioPath)
                notifyListeners()
                activeLatch?.countDown()
            }
        }
        tts = engine
    }

    private fun finishPlayback(ctx: Context, session: CallSession) {
        if (session.spec.autoHangUpAfterAudio) {
            mainHandler.postDelayed({
                if (session.completePlayback()) {
                    cleanupMediaAndNotification(ctx, session.spec.audioPath)
                    notifyListeners()
                    activeLatch?.countDown()
                }
            }, 1200L)
        } else {
            notifyListeners()
        }
    }

    private fun startRinging(ctx: Context) {
        stopRinging(ctx)
        try {
            val am = ctx.getSystemService(Context.AUDIO_SERVICE) as AudioManager
            if (am.ringerMode == AudioManager.RINGER_MODE_NORMAL) {
                val ringUri = RingtoneManager.getDefaultUri(RingtoneManager.TYPE_RINGTONE)
                    ?: RingtoneManager.getDefaultUri(RingtoneManager.TYPE_NOTIFICATION)
                if (ringUri != null) {
                    ringPlayer = MediaPlayer().apply {
                        setAudioAttributes(
                            AudioAttributes.Builder()
                                .setUsage(AudioAttributes.USAGE_NOTIFICATION_RINGTONE)
                                .setContentType(AudioAttributes.CONTENT_TYPE_SONIFICATION)
                                .build()
                        )
                        setDataSource(ctx, ringUri)
                        isLooping = true
                        prepare()
                        start()
                    }
                }
            }
            if (am.ringerMode != AudioManager.RINGER_MODE_SILENT) {
                val pattern = longArrayOf(0L, 800L, 700L)
                val vib = getVibrator(ctx)
                vib?.vibrate(VibrationEffect.createWaveform(pattern, 0))
            }
        } catch (e: Exception) {
            BridgeConfig.log("Ringtone error: ${e.message}")
        }
    }

    private fun stopRinging(ctx: Context) {
        try {
            ringPlayer?.let {
                if (it.isPlaying) it.stop()
                it.release()
            }
        } catch (_: Exception) {}
        ringPlayer = null
        try {
            getVibrator(ctx)?.cancel()
        } catch (_: Exception) {}
    }

    private fun stopPlayback() {
        try {
            audioPlayer?.let {
                if (it.isPlaying) it.stop()
                it.release()
            }
        } catch (_: Exception) {}
        audioPlayer = null
        try {
            tts?.stop()
            tts?.shutdown()
        } catch (_: Exception) {}
        tts = null
    }

    private fun cancelRingTimeout() {
        ringTimeoutRunnable?.let { mainHandler.removeCallbacks(it) }
        ringTimeoutRunnable = null
    }

    private fun cleanupMediaAndNotification(ctx: Context, audioPath: String) {
        stopRinging(ctx)
        stopPlayback()
        dismissNotification(ctx)
        if (audioPath.isNotEmpty()) {
            try { File(audioPath).delete() } catch (_: Exception) {}
        }
    }

    private fun getVibrator(ctx: Context): Vibrator? {
        return try {
            if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.S) {
                (ctx.getSystemService(Context.VIBRATOR_MANAGER_SERVICE) as VibratorManager).defaultVibrator
            } else {
                @Suppress("DEPRECATION")
                ctx.getSystemService(Context.VIBRATOR_SERVICE) as Vibrator
            }
        } catch (_: Exception) {
            null
        }
    }

    private fun launchCallActivity(ctx: Context, callId: String, action: String) {
        try {
            val intent = Intent(ctx, IncomingCallActivity::class.java).apply {
                putExtra(EXTRA_CALL_ID, callId)
                putExtra(EXTRA_ACTION, action)
                flags = Intent.FLAG_ACTIVITY_NEW_TASK or Intent.FLAG_ACTIVITY_SINGLE_TOP or Intent.FLAG_ACTIVITY_CLEAR_TOP
            }
            ctx.startActivity(intent)
        } catch (e: Exception) {
            BridgeConfig.log("Could not launch call activity directly: ${e.message}")
        }
    }

    private fun showIncomingCallNotification(ctx: Context, spec: CallSpec) {
        try {
            val mgr = ctx.getSystemService(NotificationManager::class.java)
            val channel = NotificationChannel(
                CHANNEL_ID,
                "Custroll Incoming Calls",
                NotificationManager.IMPORTANCE_HIGH
            ).apply {
                description = "Full-screen incoming calls from your AI agent."
                enableVibration(false) // Managed directly by CallManager so it stops cleanly on Answer
                setSound(null, null)
            }
            mgr.createNotificationChannel(channel)

            val showIntent = Intent(ctx, IncomingCallActivity::class.java).apply {
                putExtra(EXTRA_CALL_ID, spec.callId)
                putExtra(EXTRA_ACTION, ACTION_SHOW)
                flags = Intent.FLAG_ACTIVITY_NEW_TASK or Intent.FLAG_ACTIVITY_SINGLE_TOP or Intent.FLAG_ACTIVITY_CLEAR_TOP
            }
            val fullScreenPending = PendingIntent.getActivity(
                ctx, NOTIF_ID, showIntent, PendingIntent.FLAG_IMMUTABLE or PendingIntent.FLAG_UPDATE_CURRENT
            )

            val answerIntent = Intent(ctx, IncomingCallActivity::class.java).apply {
                putExtra(EXTRA_CALL_ID, spec.callId)
                putExtra(EXTRA_ACTION, ACTION_ANSWER)
                flags = Intent.FLAG_ACTIVITY_NEW_TASK or Intent.FLAG_ACTIVITY_SINGLE_TOP or Intent.FLAG_ACTIVITY_CLEAR_TOP
            }
            val answerPending = PendingIntent.getActivity(
                ctx, NOTIF_ID + 1, answerIntent, PendingIntent.FLAG_IMMUTABLE or PendingIntent.FLAG_UPDATE_CURRENT
            )

            val declineIntent = Intent(ctx, IncomingCallActivity::class.java).apply {
                putExtra(EXTRA_CALL_ID, spec.callId)
                putExtra(EXTRA_ACTION, ACTION_DECLINE)
                flags = Intent.FLAG_ACTIVITY_NEW_TASK or Intent.FLAG_ACTIVITY_SINGLE_TOP or Intent.FLAG_ACTIVITY_CLEAR_TOP
            }
            val declinePending = PendingIntent.getActivity(
                ctx, NOTIF_ID + 2, declineIntent, PendingIntent.FLAG_IMMUTABLE or PendingIntent.FLAG_UPDATE_CURRENT
            )

            val notif = NotificationCompat.Builder(ctx, CHANNEL_ID)
                .setSmallIcon(android.R.drawable.sym_action_call)
                .setContentTitle(spec.callerName)
                .setContentText("Incoming Agent Call — Tap Answer to listen")
                .setPriority(NotificationCompat.PRIORITY_MAX)
                .setCategory(NotificationCompat.CATEGORY_CALL)
                .setOngoing(true)
                .setAutoCancel(false)
                .setFullScreenIntent(fullScreenPending, true)
                .setContentIntent(fullScreenPending)
                .addAction(android.R.drawable.ic_menu_close_clear_cancel, "Decline", declinePending)
                .addAction(android.R.drawable.sym_action_call, "Answer", answerPending)
                .build()

            mgr.notify(NOTIF_ID, notif)
        } catch (_: Exception) {}
    }

    private fun dismissNotification(ctx: Context) {
        try {
            val mgr = ctx.getSystemService(NotificationManager::class.java)
            mgr.cancel(NOTIF_ID)
        } catch (_: Exception) {}
    }
}
