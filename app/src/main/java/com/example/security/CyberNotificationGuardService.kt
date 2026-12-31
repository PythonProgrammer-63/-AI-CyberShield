package com.example.security

import android.app.Notification
import android.service.notification.NotificationListenerService
import android.service.notification.StatusBarNotification
import com.example.data.AuditLogEntity
import com.example.data.BlockedIpEntity
import com.example.data.CyberShieldDatabase
import com.example.data.SecurityAlertEntity
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.SupervisorJob
import kotlinx.coroutines.cancel
import kotlinx.coroutines.launch

/**
 * Real-time background guard using Android's official NotificationListenerService.
 * When the user grants Notification Access, it automatically inspects incoming
 * alerts from email, WhatsApp, Instagram, Telegram, SMS, browser, and phone/dialer
 * apps for phishing links, scam cues, and threat indicators — then alerts immediately.
 */
class CyberNotificationGuardService : NotificationListenerService() {
    private val serviceScope = CoroutineScope(SupervisorJob() + Dispatchers.IO)
    private val recentFingerprints = LinkedHashMap<String, Long>(64, 0.75f, true)

    private val watchedApps = mapOf(
        "com.google.android.gm" to "Email",
        "com.microsoft.office.outlook" to "Email",
        "com.yahoo.mobile.client.android.mail" to "Email",
        "com.whatsapp" to "WhatsApp",
        "com.whatsapp.w4b" to "WhatsApp",
        "com.instagram.android" to "Instagram",
        "org.telegram.messenger" to "Telegram",
        "com.google.android.apps.messaging" to "SMS",
        "com.samsung.android.messaging" to "SMS",
        "com.android.mms" to "SMS",
        "com.google.android.dialer" to "Phone Call",
        "com.samsung.android.dialer" to "Phone Call",
        "com.android.dialer" to "Phone Call",
        "com.android.incallui" to "Phone Call",
        "com.android.chrome" to "Browser",
        "org.mozilla.firefox" to "Browser",
        "com.microsoft.emmx" to "Browser",
        "com.brave.browser" to "Browser",
    )

    override fun onNotificationPosted(sbn: StatusBarNotification?) {
        if (sbn == null) return
        val pkg = sbn.packageName ?: return
        if (pkg == packageName) return

        val extras = sbn.notification?.extras ?: return
        val title = extras.getCharSequence(Notification.EXTRA_TITLE)?.toString().orEmpty()
        val text = extras.getCharSequence(Notification.EXTRA_TEXT)?.toString().orEmpty()
        val bigText = extras.getCharSequence(Notification.EXTRA_BIG_TEXT)?.toString().orEmpty()
        val combined = listOf(title, bigText.ifBlank { text }).filter { it.isNotBlank() }.joinToString(" — ").trim()
        if (combined.length < 4) return

        val channel = watchedApps[pkg] ?: when {
            pkg.contains("mail", true) || pkg.contains("inbox", true) -> "Email"
            pkg.contains("dialer", true) || pkg.contains("call", true) || pkg.contains("phone", true) -> "Phone Call"
            pkg.contains("sms", true) || pkg.contains("mms", true) || pkg.contains("messag", true) -> "SMS"
            pkg.contains("browser", true) || pkg.contains("chrome", true) || pkg.contains("firefox", true) -> "Browser"
            else -> return
        }

        // Deduplicate same notification content within 2 minutes
        val fingerprint = "$pkg|${combined.hashCode()}"
        val now = System.currentTimeMillis()
        synchronized(recentFingerprints) {
            val prev = recentFingerprints[fingerprint]
            if (prev != null && now - prev < 120_000L) return
            recentFingerprints[fingerprint] = now
            if (recentFingerprints.size > 120) {
                val first = recentFingerprints.entries.iterator().next().key
                recentFingerprints.remove(first)
            }
        }

        serviceScope.launch {
            val isCallThreat = channel == "Phone Call" && isSuspiciousCallerAlert(combined)
            val analysis = AppThreatAnalyzer.analyzeChannelMessage(
                channel = if (channel == "Phone Call" || channel == "Browser") "Auto" else channel,
                rawText = combined,
            ).copy(inputKind = "Auto • $channel")

            val finalScore = if (isCallThreat) maxOf(analysis.riskScore, 68) else analysis.riskScore
            val finalVerdict = if (isCallThreat && analysis.riskScore < 60) {
                "SUSPICIOUS / SPAM CALL ALERT — DO NOT SHARE INFO"
            } else {
                analysis.verdict
            }
            val finalReasons = if (isCallThreat) {
                "Caller alert flagged as spam/scam/fraud risk. ${analysis.reasons}"
            } else {
                analysis.reasons
            }

            // Record & alert whenever suspicious or critical indicators appear
            if (finalScore >= 30) {
                val dao = CyberShieldDatabase.getInstance(applicationContext).dao()
                val saved = analysis.copy(
                    riskScore = finalScore,
                    verdict = finalVerdict,
                    reasons = finalReasons,
                )
                dao.insertPhishing(saved)
                val isCritical = finalScore >= 60
                dao.insertAlert(
                    SecurityAlertEntity(
                        severity = if (isCritical) "CRITICAL" else "WARNING",
                        title = "Auto Guard ($channel)",
                        detail = "$finalVerdict (${finalScore}/100) — ${combined.take(120)}",
                    ),
                )
                dao.insertAudit(
                    AuditLogEntity(
                        eventType = "AUTO_GUARD",
                        severity = if (isCritical) "CRITICAL" else "WARNING",
                        summary = "Auto-flagged $channel alert (${finalScore}/100): ${title.take(40)}",
                    ),
                )

                // Extract & optionally auto-block embedded source IP indicators on critical alerts
                val settings = dao.getSettingsOnce()
                val autoBlock = settings?.autoBlockAttackers ?: true
                if (isCritical && autoBlock) {
                    val ipv4 = Regex("""\b(?:(?:25[0-5]|2[0-4]\d|[01]?\d\d?)\.){3}(?:25[0-5]|2[0-4]\d|[01]?\d\d?)\b""").find(combined)?.value
                    if (ipv4 != null) {
                        val existing = dao.getBlockedIp(ipv4)
                        dao.upsertBlockedIp(
                            BlockedIpEntity(
                                id = existing?.id ?: 0,
                                ipAddress = ipv4,
                                reason = "Auto-blocked from $channel threat (${finalScore}/100)",
                                source = "Auto Guard",
                                attempts = (existing?.attempts ?: 0) + 1,
                                isBlocked = true,
                            ),
                        )
                    }
                }

                ThreatAlertNotifier.postThreatAlert(
                    context = applicationContext,
                    title = if (isCritical) "CRITICAL $channel Threat Detected" else "Suspicious $channel Alert",
                    body = "$finalVerdict (${finalScore}/100)\n${combined.take(140)}",
                    isCritical = isCritical,
                )
            }
        }
    }

    private fun isSuspiciousCallerAlert(text: String): Boolean {
        val rx = Regex("""(suspected spam|potential fraud|scam likely|robocall|telemarketer|fraud risk|spam call|phishing call|unknown caller.*urgent)""", RegexOption.IGNORE_CASE)
        return rx.containsMatchIn(text)
    }

    override fun onDestroy() {
        super.onDestroy()
        serviceScope.cancel()
    }
}
