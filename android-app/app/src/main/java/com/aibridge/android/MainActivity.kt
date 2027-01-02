package com.aibridge.android

import android.Manifest
import android.content.ClipData
import android.content.ClipboardManager
import android.content.Context
import android.content.Intent
import android.content.pm.PackageManager
import android.content.res.ColorStateList
import android.graphics.Color
import android.net.Uri
import android.os.Build
import android.os.Bundle
import android.os.PowerManager
import android.provider.Settings
import android.view.View
import android.widget.EditText
import android.widget.TextView
import android.widget.Toast
import androidx.appcompat.app.AppCompatActivity
import androidx.core.app.ActivityCompat
import androidx.core.content.ContextCompat
import androidx.core.view.ViewCompat
import androidx.core.view.WindowInsetsCompat
import com.google.android.material.button.MaterialButton
import com.google.android.material.color.MaterialColors
import com.google.android.material.dialog.MaterialAlertDialogBuilder
import com.google.android.material.textfield.TextInputEditText
import okhttp3.MediaType.Companion.toMediaType
import okhttp3.OkHttpClient
import okhttp3.Request
import okhttp3.RequestBody.Companion.toRequestBody
import org.json.JSONObject
import java.util.concurrent.Executors

class MainActivity : AppCompatActivity() {

    companion object {
        // Distinct dedicated colors for Connect / Disconnect independent of Material You
        private val CONNECT_GREEN = Color.parseColor("#16A34A")
        private val DISCONNECT_RED = Color.parseColor("#DC2626")
    }

    private lateinit var onboardingView: View
    private lateinit var mainView: View

    // Smart First-Use Introduction controls
    private lateinit var stepServerCard: View
    private lateinit var onboardingServerUrlInput: TextInputEditText
    private lateinit var onboardingPairingSecretInput: TextInputEditText
    private lateinit var saveOnboardingServerBtn: MaterialButton
    private lateinit var step1Card: View
    private lateinit var step2Card: View
    private lateinit var step3Card: View
    private lateinit var stepXiaomiCard: View
    private lateinit var allSetCard: View
    private lateinit var step1Btn: MaterialButton
    private lateinit var step2Btn: MaterialButton
    private lateinit var step3Btn: MaterialButton
    private lateinit var xiaomiStepAutostartBtn: MaterialButton
    private lateinit var xiaomiStepBatteryBtn: MaterialButton
    private lateinit var xiaomiStepPermsBtn: MaterialButton
    private lateinit var finishSetupBtn: MaterialButton

    // Main screen controls
    private lateinit var statusBadge: TextView
    private lateinit var settingsBtn: MaterialButton
    private lateinit var pending2faBannerBtn: MaterialButton
    private lateinit var connectToggleBtn: MaterialButton
    private lateinit var changeCodeBtn: MaterialButton
    private lateinit var copyPromptBtn: MaterialButton
    private lateinit var promptBox: EditText

    private val httpClient = OkHttpClient()
    private val bgExecutor = Executors.newSingleThreadExecutor()

    private val uiListener: () -> Unit = {
        runOnUiThread { refreshUi() }
    }

    private val twoFactorListener: (TwoFactorRequest?) -> Unit = { _ ->
        runOnUiThread { refreshPending2faBanner() }
    }

    override fun onCreate(savedInstanceState: Bundle?) {
        super.onCreate(savedInstanceState)
        setContentView(R.layout.activity_main)

        val rootContainer = findViewById<View>(R.id.rootContainer)
        ViewCompat.setOnApplyWindowInsetsListener(rootContainer) { v, insets ->
            val bars = insets.getInsets(WindowInsetsCompat.Type.systemBars())
            v.setPadding(bars.left, bars.top, bars.right, bars.bottom)
            insets
        }

        onboardingView = findViewById(R.id.onboardingView)
        mainView = findViewById(R.id.mainView)

        stepServerCard = findViewById(R.id.stepServerCard)
        onboardingServerUrlInput = findViewById(R.id.onboardingServerUrlInput)
        onboardingPairingSecretInput = findViewById(R.id.onboardingPairingSecretInput)
        saveOnboardingServerBtn = findViewById(R.id.saveOnboardingServerBtn)
        step1Card = findViewById(R.id.step1Card)
        step2Card = findViewById(R.id.step2Card)
        step3Card = findViewById(R.id.step3Card)
        stepXiaomiCard = findViewById(R.id.stepXiaomiCard)
        allSetCard = findViewById(R.id.allSetCard)
        step1Btn = findViewById(R.id.step1Btn)
        step2Btn = findViewById(R.id.step2Btn)
        step3Btn = findViewById(R.id.step3Btn)
        xiaomiStepAutostartBtn = findViewById(R.id.xiaomiStepAutostartBtn)
        xiaomiStepBatteryBtn = findViewById(R.id.xiaomiStepBatteryBtn)
        xiaomiStepPermsBtn = findViewById(R.id.xiaomiStepPermsBtn)
        finishSetupBtn = findViewById(R.id.finishSetupBtn)

        statusBadge = findViewById(R.id.statusBadge)
        settingsBtn = findViewById(R.id.settingsBtn)
        pending2faBannerBtn = findViewById(R.id.pending2faBannerBtn)
        connectToggleBtn = findViewById(R.id.connectToggleBtn)
        changeCodeBtn = findViewById(R.id.changeCodeBtn)
        copyPromptBtn = findViewById(R.id.copyPromptBtn)
        promptBox = findViewById(R.id.promptBox)
        promptBox.keyListener = null

        setupOnboardingActions()
        setupMainActions()

        if (BridgeConfig.isSetupDone(this)) {
            showMainScreen()
        } else {
            showOnboardingScreen()
        }

        // Auto-pair or generate private 8-character code once server URL is configured
        if (BridgeConfig.getHttpBaseUrl(this).isBlank()) {
            showServerNotConfiguredPrompt()
        } else if (BridgeConfig.getDeviceSecret(this).isBlank() || BridgeConfig.getToken(this).isBlank()) {
            requestNewCodeFromServer()
        } else {
            updatePromptBox(BridgeConfig.getToken(this))
        }

        // If launched from an update notification, route straight to SettingsActivity
        if (intent.getBooleanExtra(UpdateChecker.EXTRA_TRIGGER_UPDATE, false)) {
            openSettingsActivity(triggerUpdate = true)
        } else if (BridgeConfig.isAutoUpdateEnabled(this)) {
            // Auto update is ON: check in background; if install permission is granted, download & launch installer automatically
            bgExecutor.execute {
                val info = UpdateChecker.checkAndNotify(this) ?: return@execute
                if (!BridgeConfig.isAutoUpdateEnabled(this) || BridgeConfig.isAgentControlling) return@execute
                if (packageManager.canRequestPackageInstalls()) {
                    val installIntent = UpdateChecker.downloadApkForInstall(this, info)
                    if (installIntent != null) {
                        runOnUiThread {
                            if (!isFinishing && !isDestroyed && BridgeConfig.isAutoUpdateEnabled(this)) {
                                try {
                                    startActivity(installIntent)
                                } catch (_: Exception) {
                                }
                            }
                        }
                    }
                }
            }
        }
    }

    override fun onNewIntent(intent: Intent) {
        super.onNewIntent(intent)
        if (intent.getBooleanExtra(UpdateChecker.EXTRA_TRIGGER_UPDATE, false)) {
            openSettingsActivity(triggerUpdate = true)
        }
    }

    private fun openSettingsActivity(triggerUpdate: Boolean = false) {
        val intent = Intent(this, SettingsActivity::class.java).apply {
            if (triggerUpdate) putExtra(UpdateChecker.EXTRA_TRIGGER_UPDATE, true)
        }
        startActivity(intent)
    }

    private fun setupOnboardingActions() {
        saveOnboardingServerBtn.setOnClickListener {
            val raw = onboardingServerUrlInput.text?.toString()?.trim().orEmpty()
            val pairSecret = onboardingPairingSecretInput.text?.toString()?.trim().orEmpty()
            if (raw.isBlank()) {
                Toast.makeText(this, "Enter your Custroll server URL first.", Toast.LENGTH_SHORT).show()
                return@setOnClickListener
            }
            BridgeConfig.setServerUrl(this, raw)
            if (pairSecret.isNotEmpty()) {
                BridgeConfig.setPairingSecret(this, pairSecret)
            }
            Toast.makeText(this, "Server settings saved.", Toast.LENGTH_SHORT).show()
            refreshOnboardingSteps()
            if (BridgeConfig.getDeviceSecret(this).isBlank() || BridgeConfig.getToken(this).isBlank()) {
                requestNewCodeFromServer()
            }
        }

        step1Btn.setOnClickListener {
            startActivity(Intent(Settings.ACTION_ACCESSIBILITY_SETTINGS))
        }

        step2Btn.setOnClickListener {
            if (XiaomiKeepAliveHelper.isXiaomiDevice()) {
                XiaomiKeepAliveHelper.openBatterySaverSettings(this)
            } else {
                val intent = Intent(Settings.ACTION_REQUEST_IGNORE_BATTERY_OPTIMIZATIONS).apply {
                    data = Uri.parse("package:$packageName")
                }
                try {
                    startActivity(intent)
                } catch (_: Exception) {
                    startActivity(Intent(Settings.ACTION_IGNORE_BATTERY_OPTIMIZATION_SETTINGS))
                }
            }
        }

        step3Btn.setOnClickListener {
            if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.TIRAMISU) {
                ActivityCompat.requestPermissions(
                    this,
                    arrayOf(Manifest.permission.POST_NOTIFICATIONS),
                    100
                )
            } else {
                refreshOnboardingSteps()
            }
        }

        xiaomiStepAutostartBtn.setOnClickListener { XiaomiKeepAliveHelper.openAutostartSettings(this) }
        xiaomiStepBatteryBtn.setOnClickListener { XiaomiKeepAliveHelper.openBatterySaverSettings(this) }
        xiaomiStepPermsBtn.setOnClickListener { XiaomiKeepAliveHelper.openAppPermissionsSettings(this) }

        finishSetupBtn.setOnClickListener {
            val typedUrl = onboardingServerUrlInput.text?.toString()?.trim().orEmpty()
            val typedPair = onboardingPairingSecretInput.text?.toString()?.trim().orEmpty()
            if (BridgeConfig.getServerUrl(this).isBlank() && typedUrl.isNotBlank()) {
                BridgeConfig.setServerUrl(this, typedUrl)
            }
            if (typedPair.isNotBlank()) {
                BridgeConfig.setPairingSecret(this, typedPair)
            }
            BridgeConfig.setSetupDone(this, true)
            showMainScreen()
            if (BridgeConfig.getHttpBaseUrl(this).isBlank()) {
                showServerNotConfiguredPrompt()
            } else if (BridgeConfig.getDeviceSecret(this).isBlank() || BridgeConfig.getToken(this).isBlank()) {
                requestNewCodeFromServer()
            }
        }
    }

    private fun setupMainActions() {
        connectToggleBtn.setOnClickListener {
            if (BridgeConfig.isBridgeRunning) {
                val intent = Intent(this, BridgeForegroundService::class.java).apply {
                    action = BridgeForegroundService.ACTION_STOP
                }
                startService(intent)
            } else {
                if (BridgeConfig.getHttpBaseUrl(this).isBlank()) {
                    Toast.makeText(this, "Set your Custroll server URL in Settings first.", Toast.LENGTH_LONG).show()
                    openSettingsActivity()
                    return@setOnClickListener
                }
                if (BridgeConfig.getDeviceSecret(this).isBlank() || BridgeConfig.getToken(this).isBlank()) {
                    Toast.makeText(this, "Pairing device, please wait...", Toast.LENGTH_SHORT).show()
                    requestNewCodeFromServer()
                    return@setOnClickListener
                }
                if (BridgeAccessibilityService.instance == null) {
                    Toast.makeText(this, "Enable Custroll Control in Accessibility Settings first.", Toast.LENGTH_LONG).show()
                    startActivity(Intent(Settings.ACTION_ACCESSIBILITY_SETTINGS))
                    return@setOnClickListener
                }
                val intent = Intent(this, BridgeForegroundService::class.java).apply {
                    action = BridgeForegroundService.ACTION_START
                }
                ContextCompat.startForegroundService(this, intent)
            }
        }

        changeCodeBtn.setOnClickListener {
            if (BridgeConfig.getHttpBaseUrl(this).isBlank()) {
                Toast.makeText(this, "Set your Custroll server URL in Settings first.", Toast.LENGTH_LONG).show()
                openSettingsActivity()
                return@setOnClickListener
            }
            rotateCodeOnServer()
        }

        copyPromptBtn.setOnClickListener {
            val prompt = promptBox.text.toString().trim()
            if (prompt.isEmpty()) return@setOnClickListener
            val cm = getSystemService(Context.CLIPBOARD_SERVICE) as ClipboardManager
            cm.setPrimaryClip(ClipData.newPlainText("Custroll Agent Prompt", prompt))
            Toast.makeText(this, "Prompt copied!", Toast.LENGTH_SHORT).show()
        }

        settingsBtn.setOnClickListener {
            openSettingsActivity()
        }

        pending2faBannerBtn.setOnClickListener {
            val req = TwoFactorManager.getActiveRequest()
            if (req != null) {
                val intent = Intent(this, TwoFactorApprovalActivity::class.java).apply {
                    putExtra(TwoFactorManager.EXTRA_CHALLENGE_ID, req.challengeId)
                }
                startActivity(intent)
            }
        }
    }

    private fun showOnboardingScreen() {
        onboardingView.visibility = View.VISIBLE
        mainView.visibility = View.GONE
        refreshOnboardingSteps()
    }

    private fun showMainScreen() {
        onboardingView.visibility = View.GONE
        mainView.visibility = View.VISIBLE
        refreshUi()
    }

    private fun getHttpBaseUrl(): String = BridgeConfig.getHttpBaseUrl(this)

    private fun buildAgentPrompt(code: String): String {
        val base = getHttpBaseUrl()
        return """
You can control my Android phone using Custroll v3.
My private 8-character pairing code is: $code

1. Browser control (e.g. Instinct):
   Open: $base/control (enter your 8-character code on the page)

2. HTTP / curl API (preferred — text-first, deterministic, no fixed sleeps):
   Full guide & coordinate rules: GET $base/agent-guide (with Authorization header)
   Auth header: Authorization: Bearer $code (never put the code in URL query strings)
   - GET $base/api/about (device geometry, rotation, capabilities)
   - GET $base/api/screen?format=text (merged multi-window tree including system dialogs, focused node, window stack, screen_hash)
   - GET $base/api/wait?until=idle|text|screen_change|package&timeout_ms=5000 (wait deterministically instead of sleeping)
   - GET $base/api/state | GET $base/api/packages?q=...
   - POST $base/api/click (accepts node_id + optional window_id; works on permission dialogs & package installer!)
   - POST $base/api/type (ACTION_SET_TEXT + read-back -> Clipboard + PASTE fallback) | POST /api/clipboard | POST /api/paste
   - POST $base/api/batch (execute ordered ops in one round trip)
   - POST $base/api/hold_and_drag | POST /api/gesture | POST /api/key | POST /api/reset | POST /api/launch
   - GET $base/api/screenshot?raw=true&format=webp&grid=true (fallback pixels with raw-pixel coordinate grid)
   - POST $base/api/files/upload (multipart "file=@..." -> phone Downloads/Custroll/, auto-deleted from server)

3. MCP (OpenClaw, Hermes, Claude, Cursor):
   Streamable HTTP URL: $base/mcp/
   Header: Authorization: Bearer $code
        """.trimIndent()
    }

    private fun showServerNotConfiguredPrompt() {
        promptBox.setText(
            "No Custroll server URL is configured yet.\n\n" +
                "Open Settings (top right) and enter your self-hosted Custroll server URL " +
                "(for example: https://bridge.example.com) to generate your private 8-character pairing code."
        )
    }

    private fun updatePromptBox(code: String) {
        promptBox.setText(buildAgentPrompt(code))
    }

    private fun requestNewCodeFromServer() {
        val httpBase = getHttpBaseUrl()
        if (httpBase.isBlank()) {
            showServerNotConfiguredPrompt()
            return
        }
        val devName = BridgeConfig.getDeviceName(this)
        val devId = BridgeConfig.getDeviceId(this)
        val existingDeviceSecret = BridgeConfig.getDeviceSecret(this)
        val pairingSecret = BridgeConfig.getPairingSecret(this)

        if (existingDeviceSecret.isBlank() && pairingSecret.isBlank()) {
            promptBox.setText(
                "Enter your Server Pairing Secret in Settings to pair this device with $httpBase."
            )
            return
        }

        bgExecutor.execute {
            try {
                val req = if (existingDeviceSecret.isNotBlank()) {
                    val payload = JSONObject().put("label", devName).toString()
                    Request.Builder()
                        .url("$httpBase/api/codes/new")
                        .header("Authorization", "Bearer $existingDeviceSecret")
                        .header("X-Custroll-Device-Secret", existingDeviceSecret)
                        .post(payload.toRequestBody("application/json; charset=utf-8".toMediaType()))
                        .build()
                } else {
                    val payload = JSONObject()
                        .put("label", devName)
                        .put("device_id", devId)
                        .toString()
                    Request.Builder()
                        .url("$httpBase/api/devices/pair")
                        .header("X-Custroll-Pairing-Secret", pairingSecret)
                        .post(payload.toRequestBody("application/json; charset=utf-8".toMediaType()))
                        .build()
                }
                httpClient.newCall(req).execute().use { resp ->
                    val body = resp.body?.string() ?: ""
                    if (!resp.isSuccessful) throw RuntimeException("HTTP ${resp.code}")
                    val json = JSONObject(body)
                    val code = json.getString("code").trim().uppercase()
                    val returnedSecret = json.optString("device_secret", "").trim()
                    val returnedDeviceId = json.optString("device_id", "").trim()
                    if (returnedSecret.isNotEmpty()) {
                        BridgeConfig.setDeviceSecret(this, returnedSecret)
                    }
                    if (returnedDeviceId.isNotEmpty()) {
                        BridgeConfig.setDeviceId(this, returnedDeviceId)
                    }
                    BridgeConfig.save(this, BridgeConfig.getServerUrl(this), code, devName)
                    // Sync default Two-Factor Authentication setting (enabled by default) immediately
                    TwoFactorManager.syncSettingToServer(this, BridgeConfig.isTwoFactorEnabled(this))
                    runOnUiThread {
                        updatePromptBox(code)
                    }
                }
            } catch (e: Exception) {
                runOnUiThread {
                    promptBox.setText("Could not pair with Custroll server ($httpBase). Check your Server URL and Pairing Secret in Settings.\nError: ${e.message}")
                }
            }
        }
    }

    private fun rotateCodeOnServer() {
        val devSecret = BridgeConfig.getDeviceSecret(this).trim()
        val httpBase = getHttpBaseUrl()
        val devName = BridgeConfig.getDeviceName(this)
        if (devSecret.isEmpty()) {
            requestNewCodeFromServer()
            return
        }

        changeCodeBtn.isEnabled = false
        changeCodeBtn.text = "Changing..."

        bgExecutor.execute {
            try {
                val reqBuilder = Request.Builder()
                    .url("$httpBase/api/codes/rotate")
                    .header("Authorization", "Bearer $devSecret")
                    .header("X-Custroll-Device-Secret", devSecret)
                    .post("{}".toRequestBody("application/json; charset=utf-8".toMediaType()))

                httpClient.newCall(reqBuilder.build()).execute().use { resp ->
                    val body = resp.body?.string() ?: ""
                    if (!resp.isSuccessful) throw RuntimeException("HTTP ${resp.code}: $body")
                    val newCode = JSONObject(body).getString("code").trim().uppercase()
                    BridgeConfig.save(this, BridgeConfig.getServerUrl(this), newCode, devName)

                    runOnUiThread {
                        changeCodeBtn.isEnabled = true
                        changeCodeBtn.text = "Change Code"
                        updatePromptBox(newCode)

                        if (BridgeConfig.isBridgeRunning) {
                            val restartIntent = Intent(this, BridgeForegroundService::class.java).apply {
                                action = BridgeForegroundService.ACTION_START
                            }
                            ContextCompat.startForegroundService(this, restartIntent)
                        }

                        MaterialAlertDialogBuilder(this)
                            .setTitle("New Code Ready")
                            .setMessage("Here is your new code: $newCode\n\nYour old code has been removed and your prompt has been updated.")
                            .setNeutralButton("Copy Code") { _, _ ->
                                val cm = getSystemService(Context.CLIPBOARD_SERVICE) as ClipboardManager
                                cm.setPrimaryClip(ClipData.newPlainText("Custroll Code", newCode))
                                Toast.makeText(this, "Code $newCode copied!", Toast.LENGTH_SHORT).show()
                            }
                            .setPositiveButton("OK", null)
                            .show()
                    }
                }
            } catch (e: Exception) {
                runOnUiThread {
                    changeCodeBtn.isEnabled = true
                    changeCodeBtn.text = "Change Code"
                    Toast.makeText(this, "Could not change code: ${e.message}", Toast.LENGTH_LONG).show()
                }
            }
        }
    }

    override fun onResume() {
        super.onResume()
        BridgeConfig.addListener(uiListener)
        TwoFactorManager.addListener(twoFactorListener)
        refreshOnboardingSteps()
        refreshUi()
        refreshPending2faBanner()
        if (BridgeConfig.getHttpBaseUrl(this).isBlank()) {
            showServerNotConfiguredPrompt()
        } else if (BridgeConfig.getDeviceSecret(this).isBlank() || BridgeConfig.getToken(this).isBlank()) {
            requestNewCodeFromServer()
        } else {
            updatePromptBox(BridgeConfig.getToken(this))
        }
    }

    override fun onPause() {
        super.onPause()
        BridgeConfig.removeListener(uiListener)
        TwoFactorManager.removeListener(twoFactorListener)
    }

    override fun onDestroy() {
        bgExecutor.shutdownNow()
        super.onDestroy()
    }

    override fun onRequestPermissionsResult(requestCode: Int, permissions: Array<out String>, grantResults: IntArray) {
        super.onRequestPermissionsResult(requestCode, permissions, grantResults)
        refreshOnboardingSteps()
    }

    private fun isAccessibilityEnabled(): Boolean {
        if (BridgeAccessibilityService.instance != null) return true
        return try {
            val enabled = Settings.Secure.getString(contentResolver, Settings.Secure.ENABLED_ACCESSIBILITY_SERVICES) ?: ""
            enabled.contains("$packageName/", ignoreCase = true)
        } catch (_: Exception) {
            false
        }
    }

    private fun refreshOnboardingSteps() {
        // Hide any setting card that is ALREADY enabled so we never ask the user redundantly
        val serverOk = BridgeConfig.getServerUrl(this).isNotBlank()
        stepServerCard.visibility = if (serverOk) View.GONE else View.VISIBLE

        val accOk = isAccessibilityEnabled()
        step1Card.visibility = if (accOk) View.GONE else View.VISIBLE

        val pm = getSystemService(Context.POWER_SERVICE) as PowerManager
        val batteryOk = pm.isIgnoringBatteryOptimizations(packageName)
        step2Card.visibility = if (batteryOk) View.GONE else View.VISIBLE

        val notifOk = if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.TIRAMISU) {
            ContextCompat.checkSelfPermission(this, Manifest.permission.POST_NOTIFICATIONS) == PackageManager.PERMISSION_GRANTED
        } else {
            true
        }
        step3Card.visibility = if (notifOk) View.GONE else View.VISIBLE

        // Check OEM (Xiaomi / HyperOS) setting availability & activation BEFORE prompting
        val xiaomiStatus = XiaomiKeepAliveHelper.checkStatus(this)
        if (xiaomiStatus.hasAnyActionNeeded) {
            stepXiaomiCard.visibility = View.VISIBLE
            xiaomiStepAutostartBtn.visibility = if (xiaomiStatus.needsAutostart) View.VISIBLE else View.GONE
            xiaomiStepBatteryBtn.visibility = if (xiaomiStatus.needsBatterySaver) View.VISIBLE else View.GONE
            xiaomiStepPermsBtn.visibility = if (xiaomiStatus.needsBgPopup) View.VISIBLE else View.GONE
        } else {
            stepXiaomiCard.visibility = View.GONE
        }

        val allDone = serverOk && accOk && batteryOk && notifOk && !xiaomiStatus.hasAnyActionNeeded
        allSetCard.visibility = if (allDone) View.VISIBLE else View.GONE
    }

    private fun refreshUi() {
        val colorPrimaryContainer = MaterialColors.getColor(this, com.google.android.material.R.attr.colorPrimaryContainer, 0)
        val colorOnPrimaryContainer = MaterialColors.getColor(this, com.google.android.material.R.attr.colorOnPrimaryContainer, 0)
        val colorTertiaryContainer = MaterialColors.getColor(this, com.google.android.material.R.attr.colorTertiaryContainer, 0)
        val colorOnTertiaryContainer = MaterialColors.getColor(this, com.google.android.material.R.attr.colorOnTertiaryContainer, 0)
        val colorSurfaceContainerHighest = MaterialColors.getColor(this, com.google.android.material.R.attr.colorSurfaceContainerHighest, 0)
        val colorOnSurfaceVariant = MaterialColors.getColor(this, com.google.android.material.R.attr.colorOnSurfaceVariant, 0)

        // Connect / Disconnect button uses its own distinct colors independent of Material You
        val running = BridgeConfig.isBridgeRunning
        if (running) {
            connectToggleBtn.text = "Disconnect"
            connectToggleBtn.backgroundTintList = ColorStateList.valueOf(DISCONNECT_RED)
        } else {
            connectToggleBtn.text = "Connect"
            connectToggleBtn.backgroundTintList = ColorStateList.valueOf(CONNECT_GREEN)
        }
        connectToggleBtn.setTextColor(Color.WHITE)
        connectToggleBtn.iconTint = ColorStateList.valueOf(Color.WHITE)

        val controlling = running && BridgeConfig.isAgentControlling
        statusBadge.text = if (controlling) "Agent controlling now" else BridgeConfig.connectionStatus
        when {
            controlling -> {
                statusBadge.backgroundTintList = ColorStateList.valueOf(DISCONNECT_RED)
                statusBadge.setTextColor(Color.WHITE)
            }
            BridgeConfig.connectionStatus.startsWith("Connected") -> {
                statusBadge.backgroundTintList = ColorStateList.valueOf(colorPrimaryContainer)
                statusBadge.setTextColor(colorOnPrimaryContainer)
            }
            BridgeConfig.connectionStatus.startsWith("Connecting") || BridgeConfig.connectionStatus.startsWith("Reconnecting") -> {
                statusBadge.backgroundTintList = ColorStateList.valueOf(colorTertiaryContainer)
                statusBadge.setTextColor(colorOnTertiaryContainer)
            }
            else -> {
                statusBadge.backgroundTintList = ColorStateList.valueOf(colorSurfaceContainerHighest)
                statusBadge.setTextColor(colorOnSurfaceVariant)
            }
        }
        refreshPending2faBanner()
    }

    private fun refreshPending2faBanner() {
        val req = TwoFactorManager.getActiveRequest()
        if (req != null) {
            pending2faBannerBtn.text = "Someone is trying to log in (${req.clientIp}) — Tap to Review"
            pending2faBannerBtn.visibility = View.VISIBLE
        } else {
            pending2faBannerBtn.visibility = View.GONE
        }
    }
}
