package com.aibridge.android

import android.content.Intent
import android.net.Uri
import android.os.Bundle
import android.provider.Settings
import android.view.View
import android.widget.CheckBox
import android.widget.TextView
import android.widget.Toast
import androidx.appcompat.app.AlertDialog
import androidx.appcompat.app.AppCompatActivity
import androidx.core.content.FileProvider
import androidx.core.view.ViewCompat
import androidx.core.view.WindowInsetsCompat
import com.google.android.material.button.MaterialButton
import com.google.android.material.dialog.MaterialAlertDialogBuilder
import com.google.android.material.materialswitch.MaterialSwitch
import com.google.android.material.progressindicator.LinearProgressIndicator
import com.google.android.material.textfield.TextInputEditText
import okhttp3.OkHttpClient
import okhttp3.Request
import java.io.File
import java.util.concurrent.Executors

class SettingsActivity : AppCompatActivity() {

    private lateinit var backBtn: MaterialButton
    private lateinit var serverUrlInput: TextInputEditText
    private lateinit var pairingSecretInput: TextInputEditText
    private lateinit var saveServerUrlBtn: MaterialButton
    private lateinit var twoFactorCheckBox: CheckBox
    private lateinit var hideSensitiveSwitch: MaterialSwitch
    private lateinit var autoUpdateSwitch: MaterialSwitch
    private lateinit var manageApprovalsBtn: MaterialButton
    private lateinit var clearApprovalsBtn: MaterialButton
    private lateinit var viewAuditLogBtn: MaterialButton
    private lateinit var forgetDeviceBtn: MaterialButton
    private lateinit var currentVersionText: TextView
    private lateinit var checkUpdatesBtn: MaterialButton
    private lateinit var settingsUpdateBannerBtn: MaterialButton
    private lateinit var keepAliveSection: View
    private lateinit var xiaomiAutostartBtn: MaterialButton
    private lateinit var xiaomiBatteryBtn: MaterialButton
    private lateinit var xiaomiPermsBtn: MaterialButton

    private val httpClient = OkHttpClient()
    private val bgExecutor = Executors.newSingleThreadExecutor()
    private var pendingUpdateInfo: UpdateInfo? = null
    private var activeUpdateDialog: AlertDialog? = null
    private var suppressSwitchSync: Boolean = false

    override fun onCreate(savedInstanceState: Bundle?) {
        super.onCreate(savedInstanceState)
        setContentView(R.layout.activity_settings)

        val root = findViewById<View>(R.id.settingsRoot)
        ViewCompat.setOnApplyWindowInsetsListener(root) { v, insets ->
            val bars = insets.getInsets(WindowInsetsCompat.Type.systemBars())
            v.setPadding(bars.left, bars.top, bars.right, bars.bottom)
            insets
        }

        backBtn = findViewById(R.id.settingsBackBtn)
        serverUrlInput = findViewById(R.id.serverUrlInput)
        pairingSecretInput = findViewById(R.id.pairingSecretInput)
        saveServerUrlBtn = findViewById(R.id.saveServerUrlBtn)
        twoFactorCheckBox = findViewById(R.id.twoFactorCheckBox)
        hideSensitiveSwitch = findViewById(R.id.hideSensitiveSwitch)
        autoUpdateSwitch = findViewById(R.id.autoUpdateSwitch)
        manageApprovalsBtn = findViewById(R.id.manageApprovalsBtn)
        clearApprovalsBtn = findViewById(R.id.clearApprovalsBtn)
        viewAuditLogBtn = findViewById(R.id.viewAuditLogBtn)
        forgetDeviceBtn = findViewById(R.id.forgetDeviceBtn)
        currentVersionText = findViewById(R.id.currentVersionText)
        checkUpdatesBtn = findViewById(R.id.checkUpdatesBtn)
        settingsUpdateBannerBtn = findViewById(R.id.settingsUpdateBannerBtn)
        keepAliveSection = findViewById(R.id.keepAliveSection)
        xiaomiAutostartBtn = findViewById(R.id.xiaomiAutostartBtn)
        xiaomiBatteryBtn = findViewById(R.id.xiaomiBatteryBtn)
        xiaomiPermsBtn = findViewById(R.id.xiaomiPermsBtn)

        backBtn.setOnClickListener { finish() }

        serverUrlInput.setText(BridgeConfig.getHttpBaseUrl(this))
        pairingSecretInput.setText(BridgeConfig.getPairingSecret(this))
        saveServerUrlBtn.setOnClickListener {
            val raw = serverUrlInput.text?.toString()?.trim().orEmpty()
            val pairSecret = pairingSecretInput.text?.toString()?.trim().orEmpty()
            if (raw.isBlank()) {
                Toast.makeText(this, "Enter your Custroll server URL (e.g. https://bridge.example.com).", Toast.LENGTH_LONG).show()
                return@setOnClickListener
            }
            val changed = BridgeConfig.setServerUrl(this, raw)
            if (pairSecret.isNotEmpty()) {
                BridgeConfig.setPairingSecret(this, pairSecret)
            }
            serverUrlInput.setText(BridgeConfig.getHttpBaseUrl(this))
            if (changed && BridgeConfig.isBridgeRunning) {
                val stopIntent = Intent(this, BridgeForegroundService::class.java).apply {
                    action = BridgeForegroundService.ACTION_STOP
                }
                startService(stopIntent)
            }
            Toast.makeText(
                this,
                if (changed || pairSecret.isNotEmpty()) "Server settings saved. Return to the main screen to pair/connect." else "Server settings unchanged.",
                Toast.LENGTH_SHORT
            ).show()
            refreshSavedApprovalsVisibility()
        }

        val vName = try {
            packageManager.getPackageInfo(packageName, 0).versionName ?: ""
        } catch (_: Exception) {
            ""
        }
        currentVersionText.text = if (vName.isNotEmpty()) "Installed version: v$vName" else "Custroll for Android"

        twoFactorCheckBox.isChecked = BridgeConfig.isTwoFactorEnabled(this)
        twoFactorCheckBox.setOnCheckedChangeListener { _, isChecked ->
            TwoFactorManager.syncSettingToServer(this, isChecked) { synced ->
                runOnUiThread {
                    val stateText = if (isChecked) "Two-Factor Authentication enabled." else "Two-Factor Authentication disabled."
                    val msg = if (synced) stateText else "$stateText (Will sync on next connection)"
                    Toast.makeText(this, msg, Toast.LENGTH_SHORT).show()
                }
            }
        }

        hideSensitiveSwitch.isChecked = BridgeConfig.isHideSensitiveEnabled(this)
        hideSensitiveSwitch.setOnCheckedChangeListener { _, isChecked ->
            if (suppressSwitchSync) return@setOnCheckedChangeListener
            AppSettingsManager.syncHideSensitive(this, isChecked)
        }

        autoUpdateSwitch.isChecked = BridgeConfig.isAutoUpdateEnabled(this)
        autoUpdateSwitch.setOnCheckedChangeListener { _, isChecked ->
            if (suppressSwitchSync) return@setOnCheckedChangeListener
            AppSettingsManager.syncAutoUpdate(this, isChecked)
        }

        manageApprovalsBtn.setOnClickListener {
            showManageApprovalsDialog()
        }

        viewAuditLogBtn.setOnClickListener {
            showAuditLogDialog()
        }

        forgetDeviceBtn.setOnClickListener {
            confirmAndForgetDevice()
        }

        clearApprovalsBtn.setOnClickListener {
            MaterialAlertDialogBuilder(this)
                .setTitle("Clear Saved Approvals")
                .setMessage("Are you sure you want to clear your saved approvals?")
                .setNegativeButton("No", null)
                .setPositiveButton("Yes") { _, _ ->
                    clearApprovalsBtn.isEnabled = false
                    TwoFactorManager.clearSavedApprovals(this) { ok, _ ->
                        runOnUiThread {
                            clearApprovalsBtn.isEnabled = true
                            if (ok) {
                                manageApprovalsBtn.visibility = View.GONE
                                clearApprovalsBtn.visibility = View.GONE
                                MaterialAlertDialogBuilder(this)
                                    .setTitle("Approvals Cleared")
                                    .setMessage("Your saved approvals have been cleared.")
                                    .setPositiveButton("OK", null)
                                    .show()
                            } else {
                                Toast.makeText(this, "Could not reach server to clear saved approvals.", Toast.LENGTH_SHORT).show()
                            }
                        }
                    }
                }
                .show()
        }

        checkUpdatesBtn.setOnClickListener {
            checkForUpdatesManually()
        }

        settingsUpdateBannerBtn.setOnClickListener {
            val info = pendingUpdateInfo
            if (info != null) {
                showUpdateDialog(info)
            } else {
                checkForUpdatesManually()
            }
        }

        xiaomiAutostartBtn.setOnClickListener { XiaomiKeepAliveHelper.openAutostartSettings(this) }
        xiaomiBatteryBtn.setOnClickListener { XiaomiKeepAliveHelper.openBatterySaverSettings(this) }
        xiaomiPermsBtn.setOnClickListener { XiaomiKeepAliveHelper.openAppPermissionsSettings(this) }

        if (intent.getBooleanExtra(UpdateChecker.EXTRA_TRIGGER_UPDATE, false)) {
            checkForUpdatesManually()
        }
    }

    override fun onResume() {
        super.onResume()
        refreshKeepAliveVisibility()
        refreshSavedApprovalsVisibility()
        refreshAppSettingsFromServer()
    }

    private fun refreshAppSettingsFromServer() {
        AppSettingsManager.fetchSettings(this) { ok, autoUpd, hideSens ->
            runOnUiThread {
                if (!isFinishing && !isDestroyed && ok) {
                    suppressSwitchSync = true
                    try {
                        autoUpdateSwitch.isChecked = autoUpd
                        hideSensitiveSwitch.isChecked = hideSens
                    } finally {
                        suppressSwitchSync = false
                    }
                }
            }
        }
    }

    override fun onDestroy() {
        activeUpdateDialog?.dismiss()
        activeUpdateDialog = null
        bgExecutor.shutdownNow()
        super.onDestroy()
    }

    private fun refreshSavedApprovalsVisibility() {
        TwoFactorManager.fetchSettingsInfo(this) { ok, _, count ->
            runOnUiThread {
                if (!isFinishing && !isDestroyed && ok) {
                    val vis = if (count > 0) View.VISIBLE else View.GONE
                    manageApprovalsBtn.visibility = vis
                    clearApprovalsBtn.visibility = vis
                }
            }
        }
    }

    private fun showManageApprovalsDialog() {
        TwoFactorManager.fetchRules(this) { ok, rules ->
            runOnUiThread {
                if (isFinishing || isDestroyed) return@runOnUiThread
                if (!ok || rules.isEmpty()) {
                    Toast.makeText(this, "No saved approvals found.", Toast.LENGTH_SHORT).show()
                    refreshSavedApprovalsVisibility()
                    return@runOnUiThread
                }
                val labels = rules.map { r ->
                    val agent = if (r.agentName.isNotBlank()) " (${r.agentName})" else ""
                    val expStr = if (r.expiresAtSec > 0) {
                        val fmt = java.text.SimpleDateFormat("yyyy-MM-dd HH:mm", java.util.Locale.getDefault())
                        " • expires ${fmt.format(java.util.Date(r.expiresAtSec * 1000L))}"
                    } else ""
                    "${r.clientIp}$agent • ${r.mode}$expStr"
                }.toTypedArray()

                MaterialAlertDialogBuilder(this)
                    .setTitle("Revoke a Saved Approval")
                    .setItems(labels) { _, which ->
                        val target = rules[which]
                        MaterialAlertDialogBuilder(this)
                            .setTitle("Revoke Approval")
                            .setMessage("Revoke approval for ${target.clientIp}?")
                            .setNegativeButton("Cancel", null)
                            .setPositiveButton("Revoke") { _, _ ->
                                TwoFactorManager.revokeRule(this, target.ruleId) { revoked ->
                                    runOnUiThread {
                                        Toast.makeText(
                                            this,
                                            if (revoked) "Revoked ${target.clientIp}." else "Failed to revoke rule.",
                                            Toast.LENGTH_SHORT
                                        ).show()
                                        refreshSavedApprovalsVisibility()
                                    }
                                }
                            }
                            .show()
                    }
                    .setNegativeButton("Close", null)
                    .show()
            }
        }
    }

    private fun confirmAndForgetDevice() {
        MaterialAlertDialogBuilder(this)
            .setTitle("Forget This Device")
            .setMessage("Are you sure you want to forget this device? This revokes its credential on the server, unbinds its agent code, and disconnects it.")
            .setNegativeButton("Cancel", null)
            .setPositiveButton("Forget") { _, _ ->
                forgetDeviceBtn.isEnabled = false
                val httpBase = BridgeConfig.getHttpBaseUrl(this)
                val devSecret = BridgeConfig.getDeviceSecret(this)
                val devId = BridgeConfig.getDeviceId(this)
                bgExecutor.execute {
                    var serverRevoked = false
                    if (httpBase.isNotBlank() && devSecret.isNotBlank() && devId.isNotBlank()) {
                        try {
                            val encodedId = java.net.URLEncoder.encode(devId, "UTF-8")
                            val req = Request.Builder()
                                .url("$httpBase/api/devices/$encodedId")
                                .header("Authorization", "Bearer $devSecret")
                                .header("X-Custroll-Device-Secret", devSecret)
                                .delete()
                                .build()
                            httpClient.newCall(req).execute().use { resp ->
                                serverRevoked = resp.isSuccessful || resp.code == 404
                            }
                        } catch (_: Exception) {
                        }
                    }
                    runOnUiThread {
                        if (BridgeConfig.isBridgeRunning) {
                            val stopIntent = Intent(this, BridgeForegroundService::class.java).apply {
                                action = BridgeForegroundService.ACTION_STOP
                            }
                            startService(stopIntent)
                        }
                        BridgeConfig.clearDeviceCredentials(this)
                        if (isFinishing || isDestroyed) return@runOnUiThread
                        forgetDeviceBtn.isEnabled = true
                        pairingSecretInput.setText("")
                        manageApprovalsBtn.visibility = View.GONE
                        clearApprovalsBtn.visibility = View.GONE
                        val msg = if (serverRevoked) {
                            "This device has been revoked on the server and forgotten locally."
                        } else {
                            "Local device credentials were cleared. If the server was unreachable, revoke this device once it is back online."
                        }
                        MaterialAlertDialogBuilder(this)
                            .setTitle("Device Forgotten")
                            .setMessage(msg)
                            .setPositiveButton("OK", null)
                            .show()
                    }
                }
            }
            .show()
    }

    private fun showAuditLogDialog() {
        AuditLogManager.fetchRecent(this, 50) { entries ->
            runOnUiThread {
                if (isFinishing || isDestroyed) return@runOnUiThread
                val body = if (entries.isEmpty()) {
                    "No agent activity recorded yet."
                } else {
                    entries.joinToString("\n\n") { e ->
                        "${e.timeIso}\n${e.endpoint} • ${e.twoFactorDecision}\nIP: ${e.clientIp} • Agent: ${e.agentName} • Device: ${e.deviceId}"
                    }
                }
                MaterialAlertDialogBuilder(this)
                    .setTitle("Activity Audit Log (Last ${entries.size})")
                    .setMessage(body)
                    .setPositiveButton("Close", null)
                    .show()
            }
        }
    }

    private fun refreshKeepAliveVisibility() {
        val status = XiaomiKeepAliveHelper.checkStatus(this)
        if (!status.hasAnyActionNeeded) {
            keepAliveSection.visibility = View.GONE
            return
        }
        keepAliveSection.visibility = View.VISIBLE
        xiaomiAutostartBtn.visibility = if (status.needsAutostart) View.VISIBLE else View.GONE
        xiaomiBatteryBtn.visibility = if (status.needsBatterySaver) View.VISIBLE else View.GONE
        xiaomiPermsBtn.visibility = if (status.needsBgPopup) View.VISIBLE else View.GONE
    }

    private fun checkForUpdatesManually() {
        checkUpdatesBtn.isEnabled = false
        checkUpdatesBtn.text = "Checking..."
        bgExecutor.execute {
            val info = UpdateChecker.checkForUpdate(this)
            runOnUiThread {
                if (isFinishing || isDestroyed) return@runOnUiThread
                checkUpdatesBtn.isEnabled = true
                checkUpdatesBtn.text = "Check for Updates"
                if (info != null) {
                    pendingUpdateInfo = info
                    settingsUpdateBannerBtn.text = "Update Available (v${info.versionName})"
                    settingsUpdateBannerBtn.visibility = View.VISIBLE
                    showUpdateDialog(info)
                } else {
                    val vName = try {
                        packageManager.getPackageInfo(packageName, 0).versionName ?: ""
                    } catch (_: Exception) {
                        ""
                    }
                    MaterialAlertDialogBuilder(this)
                        .setTitle("Up to Date")
                        .setMessage("Custroll is already up to date (v$vName).")
                        .setPositiveButton("OK", null)
                        .show()
                }
            }
        }
    }

    private fun showUpdateDialog(info: UpdateInfo) {
        if (isFinishing || isDestroyed) return
        activeUpdateDialog?.dismiss()

        val dialogView = layoutInflater.inflate(R.layout.dialog_update, null)
        val titleTv = dialogView.findViewById<TextView>(R.id.dialogUpdateTitle)
        val notesTv = dialogView.findViewById<TextView>(R.id.dialogUpdateNotes)
        val progressWrap = dialogView.findViewById<View>(R.id.dialogProgressWrap)
        val progressBar = dialogView.findViewById<LinearProgressIndicator>(R.id.dialogProgressBar)
        val progressText = dialogView.findViewById<TextView>(R.id.dialogProgressText)
        val laterBtn = dialogView.findViewById<MaterialButton>(R.id.dialogLaterBtn)
        val updateNowBtn = dialogView.findViewById<MaterialButton>(R.id.dialogUpdateNowBtn)

        titleTv.text = "Update Available (v${info.versionName})"
        notesTv.text = info.notes.ifBlank { "A new version of Custroll is ready to install." }
        updateNowBtn.text = "Update Now"

        val dialog = MaterialAlertDialogBuilder(this)
            .setView(dialogView)
            .setCancelable(true)
            .create()
        activeUpdateDialog = dialog

        laterBtn.setOnClickListener { dialog.dismiss() }

        updateNowBtn.setOnClickListener {
            if (!packageManager.canRequestPackageInstalls()) {
                Toast.makeText(this, "Allow 'Install unknown apps' for Custroll, then tap Update Now again.", Toast.LENGTH_LONG).show()
                val intent = Intent(Settings.ACTION_MANAGE_UNKNOWN_APP_SOURCES).apply {
                    data = Uri.parse("package:$packageName")
                }
                startActivity(intent)
            } else {
                dialog.setCancelable(false)
                laterBtn.isEnabled = false
                updateNowBtn.isEnabled = false
                updateNowBtn.text = "Downloading..."
                progressWrap.visibility = View.VISIBLE
                progressBar.isIndeterminate = false
                progressBar.progress = 0
                progressText.text = "Downloading update... 0%"

                downloadAndInstallUpdate(
                    apkUrl = info.apkUrl,
                    onProgress = { pct, dlMb, totMb, indeterminate ->
                        runOnUiThread {
                            if (indeterminate) {
                                progressBar.isIndeterminate = true
                                progressText.text = String.format("Downloading update... %.1f MB", dlMb)
                            } else {
                                progressBar.isIndeterminate = false
                                progressBar.progress = pct
                                progressText.text = String.format("Downloading update... %d%% (%.1f / %.1f MB)", pct, dlMb, totMb)
                            }
                        }
                    },
                    onComplete = { installIntent ->
                        runOnUiThread {
                            progressBar.progress = 100
                            progressText.text = "Download complete! Opening installer..."
                            dialog.setCancelable(true)
                            laterBtn.isEnabled = true
                            updateNowBtn.isEnabled = true
                            updateNowBtn.text = "Install Again"
                            startActivity(installIntent)
                        }
                    },
                    onError = { errMsg ->
                        runOnUiThread {
                            dialog.setCancelable(true)
                            laterBtn.isEnabled = true
                            updateNowBtn.isEnabled = true
                            updateNowBtn.text = "Retry"
                            progressText.text = "Download failed: $errMsg"
                            Toast.makeText(this, "Update error: $errMsg", Toast.LENGTH_LONG).show()
                        }
                    }
                )
            }
        }

        dialog.show()
    }

    private fun downloadAndInstallUpdate(
        apkUrl: String,
        onProgress: (pct: Int, dlMb: Double, totMb: Double, indeterminate: Boolean) -> Unit,
        onComplete: (Intent) -> Unit,
        onError: (String) -> Unit
    ) {
        bgExecutor.execute {
            try {
                val req = Request.Builder()
                    .url(apkUrl)
                    .header("User-Agent", "Custroll-Android-Updater")
                    .get()
                    .build()
                httpClient.newCall(req).execute().use { resp ->
                    if (!resp.isSuccessful) throw RuntimeException("HTTP ${resp.code}")
                    val body = resp.body ?: throw RuntimeException("Empty APK response")
                    val totalBytes = body.contentLength()

                    val outDir = File(cacheDir, "updates").apply { mkdirs() }
                    val apkFile = File(outDir, "custroll-update.apk")

                    body.byteStream().use { input ->
                        apkFile.outputStream().use { output ->
                            val buf = ByteArray(16 * 1024)
                            var downloaded = 0L
                            var lastUiUpdate = 0L
                            while (true) {
                                val read = input.read(buf)
                                if (read == -1) break
                                output.write(buf, 0, read)
                                downloaded += read
                                val now = System.currentTimeMillis()
                                if (now - lastUiUpdate > 80L || (totalBytes > 0 && downloaded >= totalBytes)) {
                                    lastUiUpdate = now
                                    val dlMb = downloaded / (1024.0 * 1024.0)
                                    val totMb = if (totalBytes > 0) totalBytes / (1024.0 * 1024.0) else 0.0
                                    val pct = if (totalBytes > 0) ((downloaded * 100L) / totalBytes).toInt().coerceIn(0, 100) else 0
                                    onProgress(pct, dlMb, totMb, totalBytes <= 0)
                                }
                            }
                        }
                    }

                    val uri = FileProvider.getUriForFile(this, "$packageName.fileprovider", apkFile)
                    val installIntent = Intent(Intent.ACTION_VIEW).apply {
                        setDataAndType(uri, "application/vnd.android.package-archive")
                        addFlags(Intent.FLAG_GRANT_READ_URI_PERMISSION or Intent.FLAG_ACTIVITY_NEW_TASK)
                    }
                    onComplete(installIntent)
                }
            } catch (e: Exception) {
                onError(e.message ?: "Unknown error")
            }
        }
    }
}
