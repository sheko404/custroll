package com.aibridge.android

import android.content.Context
import android.content.Intent
import android.os.Bundle
import android.os.Handler
import android.os.Looper
import android.view.View
import android.view.inputmethod.InputMethodManager
import android.widget.ArrayAdapter
import android.widget.TextView
import android.widget.Toast
import androidx.appcompat.app.AppCompatActivity
import androidx.core.view.ViewCompat
import androidx.core.view.WindowInsetsCompat
import com.google.android.material.button.MaterialButton
import com.google.android.material.textfield.MaterialAutoCompleteTextView
import com.google.android.material.textfield.TextInputEditText
import com.google.android.material.textfield.TextInputLayout
import java.text.SimpleDateFormat
import java.util.Date
import java.util.Locale

class TwoFactorApprovalActivity : AppCompatActivity() {

    private lateinit var expiresBadge: TextView
    private lateinit var detailIp: TextView
    private lateinit var detailLocation: TextView
    private lateinit var detailClient: TextView
    private lateinit var detailEndpoint: TextView
    private lateinit var detailTime: TextView
    private lateinit var allowOnceBtn: MaterialButton
    private lateinit var allowAlwaysBtn: MaterialButton
    private lateinit var allowForTimeBtn: MaterialButton
    private lateinit var durationContainer: View
    private lateinit var durationInputLayout: TextInputLayout
    private lateinit var durationInput: TextInputEditText
    private lateinit var durationUnitDropdown: MaterialAutoCompleteTextView
    private lateinit var durationErrorText: TextView
    private lateinit var confirmAllowForBtn: MaterialButton
    private lateinit var denyBtn: MaterialButton

    private val handler = Handler(Looper.getMainLooper())
    private var currentRequest: TwoFactorRequest? = null

    private val tickRunnable = object : Runnable {
        override fun run() {
            val req = currentRequest ?: return
            val rem = req.remainingSeconds()
            expiresBadge.text = if (rem > 0) "${rem}s left" else "Expired"
            if (rem <= 0) {
                Toast.makeText(this@TwoFactorApprovalActivity, "Login request timed out.", Toast.LENGTH_SHORT).show()
                finish()
                return
            }
            handler.postDelayed(this, 1000L)
        }
    }

    private val requestListener: (TwoFactorRequest?) -> Unit = { req ->
        runOnUiThread {
            if (req == null) {
                finish()
            } else {
                bindRequest(req)
            }
        }
    }

    override fun onCreate(savedInstanceState: Bundle?) {
        super.onCreate(savedInstanceState)
        setContentView(R.layout.activity_two_factor)

        val root = findViewById<View>(R.id.twoFactorRoot)
        ViewCompat.setOnApplyWindowInsetsListener(root) { v, insets ->
            val bars = insets.getInsets(WindowInsetsCompat.Type.systemBars())
            v.setPadding(bars.left, bars.top, bars.right, bars.bottom)
            insets
        }

        expiresBadge = findViewById(R.id.expiresBadge)
        detailIp = findViewById(R.id.detailIp)
        detailLocation = findViewById(R.id.detailLocation)
        detailClient = findViewById(R.id.detailClient)
        detailEndpoint = findViewById(R.id.detailEndpoint)
        detailTime = findViewById(R.id.detailTime)
        allowOnceBtn = findViewById(R.id.allowOnceBtn)
        allowAlwaysBtn = findViewById(R.id.allowAlwaysBtn)
        allowForTimeBtn = findViewById(R.id.allowForTimeBtn)
        durationContainer = findViewById(R.id.durationContainer)
        durationInputLayout = findViewById(R.id.durationInputLayout)
        durationInput = findViewById(R.id.durationInput)
        durationUnitDropdown = findViewById(R.id.durationUnitDropdown)
        durationErrorText = findViewById(R.id.durationErrorText)
        confirmAllowForBtn = findViewById(R.id.confirmAllowForBtn)
        denyBtn = findViewById(R.id.denyBtn)

        val unitAdapter = ArrayAdapter(
            this,
            android.R.layout.simple_dropdown_item_1line,
            TwoFactorDurationValidator.UNITS
        )
        durationUnitDropdown.setAdapter(unitAdapter)
        durationUnitDropdown.setText(TwoFactorDurationValidator.UNITS.first(), false)

        allowOnceBtn.setOnClickListener {
            val req = currentRequest ?: return@setOnClickListener
            TwoFactorManager.submitDecision(this, req.challengeId, "allow_once")
            Toast.makeText(this, "Allowed once.", Toast.LENGTH_SHORT).show()
            finish()
        }

        allowAlwaysBtn.setOnClickListener {
            val req = currentRequest ?: return@setOnClickListener
            TwoFactorManager.submitDecision(this, req.challengeId, "allow_always")
            Toast.makeText(this, "Allowed always for ${req.clientIp}.", Toast.LENGTH_SHORT).show()
            finish()
        }

        allowForTimeBtn.setOnClickListener {
            val showing = durationContainer.visibility == View.VISIBLE
            durationContainer.visibility = if (showing) View.GONE else View.VISIBLE
            durationInputLayout.error = null
            durationErrorText.visibility = View.GONE
            if (!showing) {
                durationInput.requestFocus()
                durationInput.setSelection(durationInput.text?.length ?: 0)
                val imm = getSystemService(Context.INPUT_METHOD_SERVICE) as InputMethodManager
                imm.showSoftInput(durationInput, InputMethodManager.SHOW_IMPLICIT)
            }
        }

        confirmAllowForBtn.setOnClickListener {
            val req = currentRequest ?: return@setOnClickListener
            val selectedUnit = durationUnitDropdown.text?.toString()?.ifBlank { "Minutes" } ?: "Minutes"
            val check = TwoFactorDurationValidator.validate(durationInput.text?.toString() ?: "", selectedUnit)
            if (!check.valid) {
                durationInputLayout.error = check.error
                durationErrorText.text = check.error
                durationErrorText.visibility = View.VISIBLE
                durationInput.requestFocus()
                return@setOnClickListener
            }
            durationInputLayout.error = null
            durationErrorText.visibility = View.GONE
            TwoFactorManager.submitDecision(
                ctx = this,
                challengeId = req.challengeId,
                decision = "allow_for",
                durationValue = check.value,
                durationUnit = check.unitKey
            )
            Toast.makeText(this, "Allowed for ${check.value} ${selectedUnit.lowercase()}.", Toast.LENGTH_SHORT).show()
            finish()
        }

        denyBtn.setOnClickListener {
            val req = currentRequest ?: return@setOnClickListener
            TwoFactorManager.submitDecision(this, req.challengeId, "deny")
            Toast.makeText(this, "Login denied.", Toast.LENGTH_SHORT).show()
            finish()
        }

        val req = TwoFactorManager.getActiveRequest()
        if (req == null) {
            finish()
            return
        }
        bindRequest(req)
    }

    override fun onNewIntent(intent: Intent) {
        super.onNewIntent(intent)
        setIntent(intent)
        val req = TwoFactorManager.getActiveRequest()
        if (req != null) {
            bindRequest(req)
        } else {
            finish()
        }
    }

    override fun onResume() {
        super.onResume()
        TwoFactorManager.addListener(requestListener)
        val req = TwoFactorManager.getActiveRequest()
        if (req == null) {
            finish()
            return
        }
        bindRequest(req)
        handler.removeCallbacks(tickRunnable)
        handler.post(tickRunnable)
    }

    override fun onPause() {
        super.onPause()
        handler.removeCallbacks(tickRunnable)
        TwoFactorManager.removeListener(requestListener)
    }

    private fun bindRequest(req: TwoFactorRequest) {
        currentRequest = req
        detailIp.text = req.clientIp
        detailLocation.text = req.location
        detailClient.text = "${req.agentName} (${req.userAgent})"
        detailEndpoint.text = req.endpoint
        val fmt = SimpleDateFormat("yyyy-MM-dd HH:mm:ss", Locale.getDefault())
        detailTime.text = fmt.format(Date(req.timestampSec * 1000L))
        expiresBadge.text = "${req.remainingSeconds()}s left"
    }
}
