package com.aibridge.android

import android.app.KeyguardManager
import android.content.Context
import android.content.Intent
import android.os.Build
import android.os.Bundle
import android.view.View
import android.view.WindowManager
import android.widget.TextView
import androidx.appcompat.app.AppCompatActivity
import androidx.core.view.ViewCompat
import androidx.core.view.WindowInsetsCompat
import com.google.android.material.button.MaterialButton

class IncomingCallActivity : AppCompatActivity() {

    private lateinit var callStatusLabel: TextView
    private lateinit var callerNameText: TextView
    private lateinit var callSubtitleText: TextView
    private lateinit var ringingButtonsWrap: View
    private lateinit var activeButtonsWrap: View
    private lateinit var answerCallBtn: MaterialButton
    private lateinit var declineCallBtn: MaterialButton
    private lateinit var replayAudioBtn: MaterialButton
    private lateinit var hangUpBtn: MaterialButton

    private val sessionListener: (CallSession?) -> Unit = { session ->
        renderSession(session)
    }

    override fun onCreate(savedInstanceState: Bundle?) {
        super.onCreate(savedInstanceState)
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.O_MR1) {
            setShowWhenLocked(true)
            setTurnScreenOn(true)
        }
        window.addFlags(WindowManager.LayoutParams.FLAG_KEEP_SCREEN_ON)
        try {
            val km = getSystemService(Context.KEYGUARD_SERVICE) as KeyguardManager
            km.requestDismissKeyguard(this, null)
        } catch (_: Exception) {}

        setContentView(R.layout.activity_incoming_call)

        val root = findViewById<View>(R.id.incomingCallRoot)
        ViewCompat.setOnApplyWindowInsetsListener(root) { v, insets ->
            val bars = insets.getInsets(WindowInsetsCompat.Type.systemBars())
            val pad = (24 * resources.displayMetrics.density).toInt()
            v.setPadding(bars.left + pad, bars.top + pad, bars.right + pad, bars.bottom + pad)
            insets
        }

        callStatusLabel = findViewById(R.id.callStatusLabel)
        callerNameText = findViewById(R.id.callerNameText)
        callSubtitleText = findViewById(R.id.callSubtitleText)
        ringingButtonsWrap = findViewById(R.id.ringingButtonsWrap)
        activeButtonsWrap = findViewById(R.id.activeButtonsWrap)
        answerCallBtn = findViewById(R.id.answerCallBtn)
        declineCallBtn = findViewById(R.id.declineCallBtn)
        replayAudioBtn = findViewById(R.id.replayAudioBtn)
        hangUpBtn = findViewById(R.id.hangUpBtn)

        answerCallBtn.setOnClickListener {
            CallManager.answerCall(this)
        }
        declineCallBtn.setOnClickListener {
            CallManager.declineCall(this)
            finish()
        }
        replayAudioBtn.setOnClickListener {
            CallManager.replayCurrentAudio(this)
        }
        hangUpBtn.setOnClickListener {
            CallManager.hangUpCall(this)
            finish()
        }

        handleCallIntent(intent)
        renderSession(CallManager.getActiveSession())
    }

    override fun onNewIntent(intent: Intent) {
        super.onNewIntent(intent)
        handleCallIntent(intent)
        renderSession(CallManager.getActiveSession())
    }

    override fun onResume() {
        super.onResume()
        CallManager.addListener(sessionListener)
        renderSession(CallManager.getActiveSession())
    }

    override fun onPause() {
        super.onPause()
        CallManager.removeListener(sessionListener)
    }

    private fun handleCallIntent(intent: Intent?) {
        val callId = intent?.getStringExtra(CallManager.EXTRA_CALL_ID)
        when (intent?.getStringExtra(CallManager.EXTRA_ACTION)) {
            CallManager.ACTION_ANSWER -> CallManager.answerCall(this, callId)
            CallManager.ACTION_DECLINE -> {
                CallManager.declineCall(this, callId)
                finish()
            }
        }
    }

    private fun renderSession(session: CallSession?) {
        if (session == null || session.isTerminal()) {
            if (!isFinishing) finish()
            return
        }
        callerNameText.text = session.spec.callerName
        when (session.currentPhase()) {
            CallPhase.RINGING -> {
                callStatusLabel.text = "Incoming Agent Call"
                callSubtitleText.text = "Tap Answer to hear your agent"
                ringingButtonsWrap.visibility = View.VISIBLE
                activeButtonsWrap.visibility = View.GONE
            }
            CallPhase.ANSWERED, CallPhase.PLAYING -> {
                callStatusLabel.text = "Connected • Playing Audio"
                callSubtitleText.text = session.spec.message.ifBlank { "Playing audio message from agent..." }
                ringingButtonsWrap.visibility = View.GONE
                activeButtonsWrap.visibility = View.VISIBLE
            }
            else -> {
                if (!isFinishing) finish()
            }
        }
    }
}
