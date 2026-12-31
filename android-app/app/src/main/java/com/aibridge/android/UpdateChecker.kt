package com.aibridge.android

import android.app.NotificationChannel
import android.app.NotificationManager
import android.app.PendingIntent
import android.content.Context
import android.content.Intent
import android.os.Build
import androidx.core.app.NotificationCompat
import okhttp3.OkHttpClient
import okhttp3.Request
import org.json.JSONObject

data class UpdateInfo(
    val versionCode: Long,
    val versionName: String,
    val apkUrl: String,
    val notes: String
)

object UpdateChecker {
    private const val CHANNEL_ID = "custroll_updates_high_channel"
    private const val NOTIF_ID = 2002
    private const val USER_AGENT = "Custroll-Android-Updater"
    const val EXTRA_TRIGGER_UPDATE = "extra_trigger_update"

    @Volatile
    private var lastNotifiedVersionCode: Long = -1L

    private val client = OkHttpClient.Builder()
        .followRedirects(true)
        .followSslRedirects(true)
        .build()

    fun getGitHubVersionJsonUrl(repo: String = BridgeConfig.GITHUB_REPO): String =
        "https://github.com/$repo/releases/latest/download/version.json"

    fun getGitHubDefaultApkUrl(repo: String = BridgeConfig.GITHUB_REPO): String =
        "https://github.com/$repo/releases/latest/download/custroll.apk"

    fun getGitHubLatestApiUrl(repo: String = BridgeConfig.GITHUB_REPO): String =
        "https://api.github.com/repos/$repo/releases/latest"

    fun getLocalVersionCode(context: Context): Long {
        return try {
            val pInfo = context.packageManager.getPackageInfo(context.packageName, 0)
            if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.P) {
                pInfo.longVersionCode
            } else {
                @Suppress("DEPRECATION")
                pInfo.versionCode.toLong()
            }
        } catch (_: Exception) {
            1L
        }
    }

    fun getLocalVersionName(context: Context): String {
        return try {
            context.packageManager.getPackageInfo(context.packageName, 0).versionName ?: "0.0.0"
        } catch (_: Exception) {
            "0.0.0"
        }
    }

    fun parseVersionJson(body: String, localCode: Long, repo: String = BridgeConfig.GITHUB_REPO): UpdateInfo? {
        return try {
            val json = JSONObject(body)
            val remoteCode = json.optLong("version_code", 0L)
            if (remoteCode <= localCode) return null
            UpdateInfo(
                versionCode = remoteCode,
                versionName = json.optString("version_name", remoteCode.toString()),
                apkUrl = json.optString("apk_url", "").ifBlank { getGitHubDefaultApkUrl(repo) },
                notes = json.optString("notes", "")
            )
        } catch (_: Exception) {
            null
        }
    }

    fun compareSemver(remoteTag: String, localVersion: String): Int {
        val rParts = remoteTag.trim().removePrefix("v").removePrefix("V")
            .split(".", "-", "+").take(3).map { it.toIntOrNull() ?: 0 }
        val lParts = localVersion.trim().removePrefix("v").removePrefix("V")
            .split(".", "-", "+").take(3).map { it.toIntOrNull() ?: 0 }
        for (i in 0 until 3) {
            val r = rParts.getOrElse(i) { 0 }
            val l = lParts.getOrElse(i) { 0 }
            if (r != l) return r.compareTo(l)
        }
        return 0
    }

    fun parseGitHubReleaseApiJson(body: String, localCode: Long, localVersion: String): UpdateInfo? {
        return try {
            val json = JSONObject(body)
            val tag = json.optString("tag_name", "").trim()
            val cleanVer = tag.removePrefix("v").removePrefix("V")
            if (cleanVer.isEmpty() || compareSemver(cleanVer, localVersion) <= 0) return null

            val assets = json.optJSONArray("assets") ?: return null
            var apkUrl = ""
            for (i in 0 until assets.length()) {
                val asset = assets.optJSONObject(i) ?: continue
                val name = asset.optString("name", "")
                if (name.endsWith(".apk", ignoreCase = true)) {
                    apkUrl = asset.optString("browser_download_url", "")
                    if (apkUrl.isNotBlank()) break
                }
            }
            if (apkUrl.isBlank()) return null

            UpdateInfo(
                versionCode = localCode + 1L,
                versionName = cleanVer,
                apkUrl = apkUrl,
                notes = json.optString("body", "").ifBlank {
                    "A new version of Custroll is available on GitHub Releases."
                }
            )
        } catch (_: Exception) {
            null
        }
    }

    /** Blocking network check against GitHub Releases — call from a background thread. */
    fun checkForUpdate(context: Context): UpdateInfo? {
        val localCode = getLocalVersionCode(context)
        val localName = getLocalVersionName(context)
        val repo = BridgeConfig.GITHUB_REPO
        val cb = System.currentTimeMillis()

        // 1. Primary: GitHub Releases CDN version.json (no API rate limit)
        try {
            val req = Request.Builder()
                .url("${getGitHubVersionJsonUrl(repo)}?_=$cb")
                .header("User-Agent", USER_AGENT)
                .header("Cache-Control", "no-cache")
                .get()
                .build()
            client.newCall(req).execute().use { resp ->
                if (resp.isSuccessful) {
                    val body = resp.body?.string()
                    if (!body.isNullOrBlank()) {
                        return parseVersionJson(body, localCode, repo)
                    }
                }
            }
        } catch (_: Exception) {
            // Fall through to GitHub Releases API fallback
        }

        // 2. Fallback: GitHub Releases REST API
        return try {
            val req = Request.Builder()
                .url(getGitHubLatestApiUrl(repo))
                .header("User-Agent", USER_AGENT)
                .header("Accept", "application/vnd.github+json")
                .get()
                .build()
            client.newCall(req).execute().use { resp ->
                if (!resp.isSuccessful) return null
                val body = resp.body?.string() ?: return null
                parseGitHubReleaseApiJson(body, localCode, localName)
            }
        } catch (_: Exception) {
            null
        }
    }

    fun checkAndNotify(context: Context): UpdateInfo? {
        val info = checkForUpdate(context) ?: return null
        if (info.versionCode != lastNotifiedVersionCode) {
            lastNotifiedVersionCode = info.versionCode
            showUpdateNotification(context, info)
        }
        return info
    }

    fun showUpdateNotification(context: Context, info: UpdateInfo) {
        try {
            val mgr = context.getSystemService(NotificationManager::class.java)
            val channel = NotificationChannel(
                CHANNEL_ID,
                "Custroll Updates",
                NotificationManager.IMPORTANCE_HIGH
            ).apply {
                description = "Notifies when a new version of Custroll is available."
                enableVibration(true)
            }
            mgr.createNotificationChannel(channel)

            val intent = Intent(context, MainActivity::class.java).apply {
                putExtra(EXTRA_TRIGGER_UPDATE, true)
                flags = Intent.FLAG_ACTIVITY_NEW_TASK or Intent.FLAG_ACTIVITY_CLEAR_TOP or Intent.FLAG_ACTIVITY_SINGLE_TOP
            }
            val pending = PendingIntent.getActivity(
                context,
                NOTIF_ID,
                intent,
                PendingIntent.FLAG_IMMUTABLE or PendingIntent.FLAG_UPDATE_CURRENT
            )

            val notif = NotificationCompat.Builder(context, CHANNEL_ID)
                .setContentTitle("Custroll Update Available (v${info.versionName})")
                .setContentText("Tap to open Custroll and install the new update.")
                .setPriority(NotificationCompat.PRIORITY_HIGH)
                .setDefaults(NotificationCompat.DEFAULT_ALL)
                .setSmallIcon(android.R.drawable.stat_sys_download_done)
                .setContentIntent(pending)
                .setAutoCancel(true)
                .build()

            mgr.notify(NOTIF_ID, notif)
        } catch (_: Exception) {
            // Ignore if POST_NOTIFICATIONS permission was not granted
        }
    }
}
