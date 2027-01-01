package com.aibridge.android

import java.util.concurrent.atomic.AtomicLong

data class CapturedNotice(
    val id: Long,
    val kind: String, // "notification" or "toast"
    val packageName: String,
    val title: String,
    val text: String,
    val subText: String = "",
    val timestampMs: Long,
    val source: String, // "notification_listener" or "accessibility_events"
    val key: String = "",
    val ongoing: Boolean = false
)

/**
 * Pure-Kotlin thread-safe ring buffer storing recent Android notifications and transient toasts.
 * Zero Android framework dependencies so it can be thoroughly unit-tested on JVM.
 */
object NotificationStore {
    const val OTP_PLACEHOLDER = "[OTP_REDACTED]"
    private const val MAX_NOTIFICATIONS = 100
    private const val MAX_TOASTS = 50

    private val OTP_KEYWORD_REGEX = Regex(
        "(?i)\\b(otp|one[-\\s]?time|verification\\s+code|verify\\s+code|security\\s+code|login\\s+code|sign[-\\s]?in\\s+code|passcode|auth(?:entication)?\\s+code|2fa|mfa|confirm(?:ation)?\\s+code|pin\\s+code|secret\\s+code)\\b|رمز\\s*التحقق|كود\\s*التحقق|رمز\\s*التأكيد"
    )
    private val OTP_DIGITS_REGEX = Regex("\\b\\d{4,8}\\b|\\b\\d{3}[\\s-]\\d{3}\\b")
    private val AUTH_APP_PACKAGES = listOf("authenticator", "authy", "duomobile", "duosecurity", "aegis", "andotp", "okta")

    fun isOtpLike(packageName: String, text: String): Boolean {
        val t = text.trim()
        if (t.isEmpty()) return false
        val hasDigits = OTP_DIGITS_REGEX.containsMatchIn(t)
        if (!hasDigits) return false
        if (OTP_KEYWORD_REGEX.containsMatchIn(t)) return true
        val p = packageName.trim().lowercase()
        return AUTH_APP_PACKAGES.any { p.contains(it) }
    }

    fun redactOtpText(packageName: String, text: String, contextText: String = ""): String {
        val combined = if (contextText.isNotEmpty()) "$contextText $text" else text
        return if (isOtpLike(packageName, combined)) OTP_PLACEHOLDER else text
    }

    private val idSeq = AtomicLong(0L)
    private val lock = Any()
    private val notifications = ArrayDeque<CapturedNotice>()
    private val toasts = ArrayDeque<CapturedNotice>()

    fun recordToast(
        packageName: String,
        text: String,
        timestampMs: Long = System.currentTimeMillis()
    ): CapturedNotice? {
        val cleaned = redactOtpText(packageName, text.trim())
        if (cleaned.isEmpty()) return null
        val rec = CapturedNotice(
            id = idSeq.incrementAndGet(),
            kind = "toast",
            packageName = packageName.ifBlank { "unknown" },
            title = "",
            text = cleaned,
            timestampMs = timestampMs,
            source = "accessibility_events"
        )
        synchronized(lock) {
            toasts.addFirst(rec)
            while (toasts.size > MAX_TOASTS) toasts.removeLast()
        }
        return rec
    }

    fun recordNotification(
        packageName: String,
        title: String,
        text: String,
        subText: String = "",
        timestampMs: Long = System.currentTimeMillis(),
        source: String = "accessibility_events",
        key: String = "",
        ongoing: Boolean = false
    ): CapturedNotice? {
        val rawTitle = title.trim()
        val rawText = text.trim()
        val rawSub = subText.trim()
        if (rawTitle.isEmpty() && rawText.isEmpty() && rawSub.isEmpty()) return null
        val combined = "$rawTitle $rawText $rawSub"
        val cleanTitle = if (isOtpLike(packageName, rawTitle)) OTP_PLACEHOLDER else rawTitle
        val cleanText = redactOtpText(packageName, rawText, combined)
        val cleanSub = redactOtpText(packageName, rawSub, combined)
        val rec = CapturedNotice(
            id = idSeq.incrementAndGet(),
            kind = "notification",
            packageName = packageName.ifBlank { "unknown" },
            title = cleanTitle,
            text = cleanText,
            subText = cleanSub,
            timestampMs = timestampMs,
            source = source,
            key = key,
            ongoing = ongoing
        )
        synchronized(lock) {
            // Avoid exact back-to-back duplicate within 1.5s from overlapping listener + accessibility event
            val recentDup = notifications.firstOrNull { prev ->
                prev.packageName == rec.packageName &&
                    prev.title == rec.title &&
                    prev.text == rec.text &&
                    kotlin.math.abs(rec.timestampMs - prev.timestampMs) < 1500L
            }
            if (recentDup != null) return recentDup
            notifications.addFirst(rec)
            while (notifications.size > MAX_NOTIFICATIONS) notifications.removeLast()
        }
        return rec
    }

    fun matchesFilter(
        rec: CapturedNotice,
        sinceMs: Long = 0L,
        pkgFilter: String = "",
        query: String = ""
    ): Boolean {
        if (sinceMs > 0L && rec.timestampMs < sinceMs) return false
        val p = pkgFilter.trim().lowercase()
        if (p.isNotEmpty() && !rec.packageName.lowercase().contains(p)) return false
        val q = query.trim().lowercase()
        if (q.isNotEmpty() && q != "*") {
            val hit = rec.title.lowercase().contains(q) ||
                rec.text.lowercase().contains(q) ||
                rec.subText.lowercase().contains(q) ||
                rec.packageName.lowercase().contains(q)
            if (!hit) return false
        }
        return true
    }

    fun queryToasts(
        sinceMs: Long = 0L,
        pkgFilter: String = "",
        query: String = "",
        limit: Int = 50
    ): List<CapturedNotice> {
        val capped = limit.coerceIn(1, MAX_TOASTS)
        synchronized(lock) {
            return toasts.filter { matchesFilter(it, sinceMs, pkgFilter, query) }.take(capped)
        }
    }

    fun queryNotifications(
        sinceMs: Long = 0L,
        pkgFilter: String = "",
        query: String = "",
        limit: Int = 50
    ): List<CapturedNotice> {
        val capped = limit.coerceIn(1, MAX_NOTIFICATIONS)
        synchronized(lock) {
            return notifications.filter { matchesFilter(it, sinceMs, pkgFilter, query) }.take(capped)
        }
    }

    fun mergeActiveAndRecent(
        active: List<CapturedNotice>,
        sinceMs: Long = 0L,
        pkgFilter: String = "",
        query: String = "",
        limit: Int = 50
    ): List<CapturedNotice> {
        val capped = limit.coerceIn(1, MAX_NOTIFICATIONS)
        val seen = HashSet<String>()
        val combined = mutableListOf<CapturedNotice>()
        for (a in active) {
            if (!matchesFilter(a, sinceMs, pkgFilter, query)) continue
            val sig = if (a.key.isNotEmpty()) a.key else "${a.packageName}|${a.title}|${a.text}"
            if (seen.add(sig)) combined.add(a)
        }
        val recent = queryNotifications(sinceMs, pkgFilter, query, MAX_NOTIFICATIONS)
        for (r in recent) {
            val sig = if (r.key.isNotEmpty()) r.key else "${r.packageName}|${r.title}|${r.text}"
            if (seen.add(sig)) combined.add(r)
        }
        return combined.sortedByDescending { it.timestampMs }.take(capped)
    }

    fun clearAll() {
        synchronized(lock) {
            notifications.clear()
            toasts.clear()
        }
    }
}
