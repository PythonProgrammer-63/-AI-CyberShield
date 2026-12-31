package com.example.security

import android.app.ActivityManager
import android.app.ApplicationExitInfo
import android.content.Context
import android.os.Build
import com.example.data.ApkScanEntity
import com.example.data.NetworkHostEntity
import com.example.data.PhishingEntity
import com.example.data.PrivacyEntity
import com.example.data.ThreatEntity
import com.example.data.VulnerabilityEntity
import java.net.URI
import java.text.SimpleDateFormat
import java.util.Date
import java.util.Locale
import kotlin.math.exp
import kotlin.math.ln
import kotlin.math.min

data class AttackVector(
    val tactic: String,
    val title: String,
    val severity: String, // "CRITICAL" | "HIGH" | "MEDIUM" | "LOW" | "DEFENDED"
    val evidence: String,
    val countermeasure: String,
    val actionLabel: String,
    val targetScreen: String, // "APK_LOGS" | "PRIVACY" | "PHISHING" | "VULNERABILITIES" | "NETWORK" | "A11Y_SETTINGS" | "SECURITY_SETTINGS" | "SCAN"
)

/**
 * Defensive analyzers for:
 * 1) Attacker Perspective (kill-chain exposure derived from real device + DB findings)
 * 2) Email / WhatsApp / Instagram / SMS phishing & scam message inspection
 * 3) Official ActivityManager historical exit-reason logs + imported log scanning
 */
object AppThreatAnalyzer {

    fun calculateAttackSurfaceScore(vectors: List<AttackVector>): Int {
        if (vectors.isEmpty()) return 0
        var risk = 0
        vectors.forEach { v ->
            risk += when (v.severity) {
                "CRITICAL" -> 26
                "HIGH" -> 16
                "MEDIUM" -> 9
                "LOW" -> 4
                else -> 0
            }
        }
        return risk.coerceIn(0, 100)
    }

    fun buildAttackerPerspective(
        snapshot: LiveDeviceSnapshot?,
        hosts: List<NetworkHostEntity>,
        vulns: List<VulnerabilityEntity>,
        threats: List<ThreatEntity>,
        apkScans: List<ApkScanEntity>,
        privacyItems: List<PrivacyEntity>,
    ): List<AttackVector> {
        val vectors = mutableListOf<AttackVector>()
        val checks = snapshot?.checks?.associateBy { it.id }.orEmpty()

        // 1. Initial Access: Phishing & Sideloaded APKs
        val riskyApks = apkScans.filter { it.riskScore >= 30 }
        val unknownInstalls = checks["unknown_sources"]?.status == "WARN"
        val sideloadedApps = privacyItems.count { it.category.contains("Sideload", ignoreCase = true) || it.category.contains("Unknown", ignoreCase = true) }
        vectors += AttackVector(
            tactic = "INITIAL ACCESS",
            title = "Sideloaded & Unverified APKs",
            severity = when {
                riskyApks.any { it.riskScore >= 65 } -> "CRITICAL"
                unknownInstalls || riskyApks.isNotEmpty() || sideloadedApps > 0 -> "HIGH"
                else -> "DEFENDED"
            },
            evidence = buildString {
                append(if (unknownInstalls) "Install unknown apps is enabled. " else "Unknown-source installs blocked for CyberShield. ")
                if (riskyApks.isNotEmpty()) append("${riskyApks.size} risky APK scan(s) recorded. ")
                if (sideloadedApps > 0) append("$sideloadedApps installed app(s) show non-store/unknown installer origin.")
            }.trim(),
            countermeasure = "Always inspect downloaded APKs with the Pre-Install APK Scanner before installing and keep unknown-source installs disabled.",
            actionLabel = "Open APK Scanner",
            targetScreen = "APK_LOGS",
        )

        // 2. Credential Access: Screen Lock
        val lockStatus = checks["screen_lock"]?.status
        vectors += AttackVector(
            tactic = "CREDENTIAL ACCESS",
            title = "Physical Device Lock Bypass",
            severity = if (lockStatus == "CRITICAL") "CRITICAL" else "DEFENDED",
            evidence = checks["screen_lock"]?.detail ?: "Run a live device scan to inspect screen lock state.",
            countermeasure = "Enable a strong PIN/password and biometric lock with short auto-lock timeout.",
            actionLabel = "Security Settings",
            targetScreen = "SECURITY_SETTINGS",
        )

        // 3. Persistence / Spyware: Accessibility Services
        val a11y = snapshot?.enabledAccessibilityServices.orEmpty()
        vectors += AttackVector(
            tactic = "PERSISTENCE & SPYWARE",
            title = "Active Accessibility Screen Readers",
            severity = if (a11y.isEmpty()) "DEFENDED" else if (a11y.any { it.capabilities.contains("Read Screen") }) "HIGH" else "MEDIUM",
            evidence = if (a11y.isEmpty()) {
                "No third-party Accessibility services are enabled."
            } else {
                "Enabled: ${a11y.joinToString(", ") { "${it.label} (${it.capabilities})" }}"
            },
            countermeasure = "Attacking apps abuse Accessibility to read OTPs and bank screens. Disable any service you do not actively require.",
            actionLabel = "Audit Accessibility",
            targetScreen = "A11Y_SETTINGS",
        )

        // 4. Execution: ADB / Developer Options / Debuggable Apps
        val adbOn = checks["adb"]?.status == "WARN"
        val debugApps = privacyItems.count { it.category.contains("Debuggable", ignoreCase = true) }
        vectors += AttackVector(
            tactic = "EXECUTION",
            title = "Debugging Interfaces & Debuggable Apps",
            severity = when {
                debugApps > 0 && adbOn -> "HIGH"
                adbOn || debugApps > 0 -> "MEDIUM"
                else -> "DEFENDED"
            },
            evidence = "${if (adbOn) "USB Debugging (ADB) is ON. " else "ADB is OFF. "}$debugApps visible app(s) flagged as debuggable.",
            countermeasure = "Turn off USB Debugging on personal phones and remove untrusted debuggable apps.",
            actionLabel = "Review Apps",
            targetScreen = "PRIVACY",
        )

        // 5. Privilege Escalation: Root / Test-Keys & Legacy SDK
        val rootStatus = checks["root_check"]?.status
        val legacyApps = privacyItems.count { it.category.contains("Legacy SDK", ignoreCase = true) }
        vectors += AttackVector(
            tactic = "PRIVILEGE ESCALATION",
            title = "OS Integrity & Legacy Target SDKs",
            severity = when {
                rootStatus == "CRITICAL" -> "CRITICAL"
                rootStatus == "WARN" || legacyApps > 0 -> "MEDIUM"
                else -> "DEFENDED"
            },
            evidence = "${checks["root_check"]?.detail ?: "OS check pending."} Legacy SDK (<29) apps flagged: $legacyApps.",
            countermeasure = "Avoid banking or sensitive credentials on rooted/test-keys devices and replace abandoned apps targeting old Android SDKs.",
            actionLabel = "Inspect Apps",
            targetScreen = "PRIVACY",
        )

        // 6. Collection: Malicious / Background Data-Stealing App Indicators
        val criticalApps = privacyItems.filter { it.riskLevel == "CRITICAL" }
        vectors += AttackVector(
            tactic = "COLLECTION & EXFILTRATION",
            title = "Apps With Malicious / Data-Stealing Signals",
            severity = if (criticalApps.isNotEmpty()) "CRITICAL" else "DEFENDED",
            evidence = if (criticalApps.isEmpty()) {
                "All checked visible apps are NORMAL — no malicious or background data-stealing indicators detected."
            } else {
                "${criticalApps.size} CRITICAL app(s) flagged (${criticalApps.take(3).joinToString(", ") { it.appName }})."
            },
            countermeasure = "Inspect flagged CRITICAL apps immediately, revoke SMS/Accessibility/Background Location access, or uninstall untrusted apps.",
            actionLabel = "Review Apps",
            targetScreen = "PRIVACY",
        )

        // 7. Network Exposure & Interception
        val vpnOn = snapshot?.vpnActive == true
        val wifiNoVpn = snapshot?.networkTransport == "Wi-Fi" && !vpnOn
        val openRiskPorts = hosts.count { h ->
            listOf("21", "23", "445", "3389", "6379").any { p -> h.openPorts.contains(p) }
        }
        vectors += AttackVector(
            tactic = "NETWORK EXPOSURE",
            title = "Unencrypted Wi-Fi & Exposed Services",
            severity = when {
                openRiskPorts > 0 || vulns.any { it.severity == "CRITICAL" } -> "HIGH"
                wifiNoVpn || vulns.isNotEmpty() -> "MEDIUM"
                else -> "DEFENDED"
            },
            evidence = "Transport: ${snapshot?.networkTransport ?: "Unknown"} (VPN: ${if (vpnOn) "On" else "Off"}) • Hosts with risky ports: $openRiskPorts • Saved vulns: ${vulns.size}.",
            countermeasure = "Enable a trusted VPN on public Wi-Fi, close legacy FTP/Telnet/SMB/Redis ports, and patch flagged CVEs.",
            actionLabel = if (vulns.isNotEmpty()) "View Vulns" else "Network Map",
            targetScreen = if (vulns.isNotEmpty()) "VULNERABILITIES" else "NETWORK",
        )

        // 8. Active Log / Threat Signals
        val highThreats = threats.count { it.riskScore >= 50 }
        vectors += AttackVector(
            tactic = "INCIDENT SIGNALS",
            title = "Malicious Log Indicators",
            severity = if (highThreats > 0) "HIGH" else "DEFENDED",
            evidence = if (highThreats == 0) {
                "No high-severity threat log events recorded yet."
            } else {
                "$highThreats high/critical log analysis finding(s) saved in Threat History."
            },
            countermeasure = "Import suspicious app, firewall, or crash logs to verify active abuse indicators.",
            actionLabel = "Scan Logs",
            targetScreen = "SCAN",
        )

        return vectors.sortedByDescending {
            when (it.severity) {
                "CRITICAL" -> 4
                "HIGH" -> 3
                "MEDIUM" -> 2
                "LOW" -> 1
                else -> 0
            }
        }
    }

    fun analyzeChannelMessage(channel: String, rawText: String): PhishingEntity {
        val text = rawText.trim()
        val lower = text.lowercase()
        val detectedChannel = if (channel == "Auto") {
            when {
                lower.contains("from:") && (lower.contains("subject:") || lower.contains("reply-to:")) -> "Email"
                lower.contains("wa.me/") || lower.contains("whatsapp") || lower.contains("forwarded many times") -> "WhatsApp"
                lower.contains("instagram") || lower.contains("collab") || lower.contains("dm me") || lower.contains("verified badge") -> "Instagram"
                lower.startsWith("http://") || lower.startsWith("https://") || (text.contains(".") && !text.contains(" ")) -> "URL"
                else -> "SMS / Chat"
            }
        } else {
            channel
        }

        val reasons = mutableListOf<String>()
        var score = 0

        // Email header & attachment heuristics
        if (detectedChannel == "Email" || lower.contains("from:") || lower.contains("reply-to:")) {
            val fromDomain = Regex("""from:.*?@([a-z0-9.-]+\.[a-z]{2,})""", RegexOption.IGNORE_CASE).find(text)?.groupValues?.get(1)?.lowercase()
            val replyDomain = Regex("""reply-to:.*?@([a-z0-9.-]+\.[a-z]{2,})""", RegexOption.IGNORE_CASE).find(text)?.groupValues?.get(1)?.lowercase()
            if (fromDomain != null && replyDomain != null && fromDomain != replyDomain) {
                score += 28
                reasons += "Email Reply-To ($replyDomain) does not match From sender ($fromDomain)."
            }
            if (Regex("""(spf|dkim|dmarc)\s*[:=]\s*(fail|softfail|none)""", RegexOption.IGNORE_CASE).containsMatchIn(text)) {
                score += 24
                reasons += "Email authentication failure (SPF/DKIM/DMARC)."
            }
            if (Regex("""\b\S+\.(apk|exe|scr|bat|vbs|iso|html?|zip|rar)\b""", RegexOption.IGNORE_CASE).containsMatchIn(text)) {
                score += 22
                reasons += "Mentions risky attachment extension (.apk/.exe/.zip/.html/etc.)."
            }
        }

        // Social / WhatsApp / Instagram / SMS scam patterns
        val scamPatterns = listOf(
            Triple(Regex("""(daily income|part[- ]?time job|like and earn|telegram task|youtube subscribe.*pay|work from home.*\d+)""", RegexOption.IGNORE_CASE), 28, "Fake job / task-scam lure commonly spread on WhatsApp/Telegram."),
            Triple(Regex("""(collab|paid partnership|brand ambassador|free product|blue tick|verified badge|copyright strike.*appeal)""", RegexOption.IGNORE_CASE), 24, "Instagram impersonation / fake collab or verification-badge scam."),
            Triple(Regex("""(upi|paytm|gpay|phonepe|refund|kyc|pan card|aadhaar).{0,24}(update|verify|expire|blocked|pin|otp|approve)""", RegexOption.IGNORE_CASE), 28, "UPI/KYC payment or identity-theft lure."),
            Triple(Regex("""(share|send|forward).{0,16}\b(otp|code|pin|cvv|password)\b""", RegexOption.IGNORE_CASE), 34, "Requests sensitive OTP/PIN/password."),
            Triple(Regex("""(crypto|bitcoin|usdt|forex|guaranteed profit|double your money)""", RegexOption.IGNORE_CASE), 26, "Investment / crypto doubling scam cue."),
            Triple(Regex("""(apk|update app|install from link|download now).{0,24}(bank|tax|challan|courier|wedding|card)""", RegexOption.IGNORE_CASE), 36, "Deceptive APK malware delivery lure."),
            Triple(Regex("""(urgent|immediately|24 hours|final warning|suspended|account locked|parcel held|customs fee)""", RegexOption.IGNORE_CASE), 20, "Urgency/fear pressure tactic."),
            Triple(Regex("""(lottery|jackpot|won \$|won rs|gift card|wire transfer)""", RegexOption.IGNORE_CASE), 24, "Prize / advance-fee scam cue."),
        )
        for ((rx, weight, msg) in scamPatterns) {
            if (rx.containsMatchIn(text)) {
                score += weight
                reasons += msg
            }
        }

        // Logistic bag-of-words booster
        val tokenWeights = mapOf(
            "otp" to 1.8, "suspended" to 1.5, "kyc" to 1.5, "urgent" to 1.2, "verify" to 1.1,
            "telegram" to 1.1, "apk" to 1.7, "password" to 1.2, "crypto" to 1.1, "guaranteed" to 1.2,
            "refund" to 1.0, "copyright" to 1.0, "prize" to 1.4,
        )
        val tokens = Regex("[a-z]{3,}").findAll(lower).map { it.value }.toSet()
        val prob = 1.0 / (1.0 + exp(-(-1.8 + tokens.sumOf { tokenWeights[it] ?: 0.0 })))
        if (prob >= 0.58) {
            score += (prob * 22).toInt()
            reasons += "Scam-text classifier probability: ${"%.2f".format(prob)}."
        }

        // Extract and inspect embedded URLs (plus direct URL input)
        val urls = Regex("""https?://\S+""", RegexOption.IGNORE_CASE).findAll(text).map { it.value }.toList()
            .ifEmpty { if (detectedChannel == "URL") listOf(text) else emptyList() }
        val badTlds = setOf("xyz", "top", "tk", "ml", "ga", "cf", "gq", "zip", "click", "rest", "icu")
        val shorteners = setOf("bit.ly", "tinyurl.com", "t.co", "rb.gy", "is.gd", "cutt.ly", "shorturl.at")
        val brands = listOf("paypal", "google", "microsoft", "apple", "amazon", "instagram", "whatsapp", "meta", "bank", "chase", "sbi", "hdfc", "netflix")
        urls.take(4).forEach { u ->
            val cleaned = u.trimEnd('.', ',', ';', ')', ']')
            val uri = try { URI(if (cleaned.contains("://")) cleaned else "http://$cleaned") } catch (_: Exception) { null } ?: return@forEach
            val host = (uri.host ?: "").lowercase()
            val path = (uri.path ?: "").lowercase()
            if (host in shorteners) { score += 18; reasons += "Shortened link ($host) hides final destination." }
            if (cleaned.contains("@")) { score += 26; reasons += "URL contains '@' which can mask the true host." }
            if (Regex("""^\d{1,3}(\.\d{1,3}){3}$""").matches(host)) { score += 26; reasons += "URL uses raw IP address ($host)." }
            if (host.contains("xn--")) { score += 24; reasons += "Punycode lookalike domain detected." }
            val tld = host.substringAfterLast(".", "")
            if (tld in badTlds) { score += 14; reasons += "High-abuse TLD (.$tld)." }
            if (path.endsWith(".apk")) { score += 34; reasons += "Direct .apk download link detected." }
            if (host.length >= 18 && shannonEntropy(host) >= 3.85) { score += 14; reasons += "Random/high-entropy hostname ($host)." }
            brands.firstOrNull { b -> host.contains(b) && !host.endsWith("$b.com") && !host.endsWith(".$b.com") && (host.contains("-") || path.contains("login") || path.contains("verify") || path.contains("badge")) }?.let {
                score += 24; reasons += "Possible '$it' lookalike domain ($host)."
            }
        }

        val finalScore = min(100, score)
        val verdict = when {
            finalScore >= 60 -> "HIGH RISK — LIKELY PHISHING / SCAM"
            finalScore >= 30 -> "SUSPICIOUS — VERIFY SENDER DIRECTLY"
            else -> "LOW RISK — STAY CAUTIOUS"
        }
        return PhishingEntity(
            indicator = text.take(180),
            inputKind = detectedChannel,
            verdict = verdict,
            riskScore = finalScore,
            reasons = if (reasons.isEmpty()) "No strong scam indicators matched. Never share OTPs or install APKs from chats." else reasons.distinct().joinToString(" • "),
        )
    }

    fun readHistoricalExitLogs(context: Context): List<String> {
        if (Build.VERSION.SDK_INT < Build.VERSION_CODES.R) {
            return listOf("Detailed system exit-reason logs require Android 11 (API 30) or higher. Use 'Import Log File' above to scan exported logs.")
        }
        return try {
            val am = context.getSystemService(Context.ACTIVITY_SERVICE) as? ActivityManager
                ?: return listOf("ActivityManager unavailable on this device.")
            val sdf = SimpleDateFormat("MMM dd HH:mm:ss", Locale.US)
            val exits = am.getHistoricalProcessExitReasons(null, 0, 20)
            if (exits.isEmpty()) {
                listOf("No recent process exit/crash events recorded for this app sandbox.")
            } else {
                exits.map { info ->
                    val reason = when (info.reason) {
                        ApplicationExitInfo.REASON_ANR -> "ANR (Unresponsive)"
                        ApplicationExitInfo.REASON_CRASH -> "App Crash"
                        ApplicationExitInfo.REASON_CRASH_NATIVE -> "Native Crash"
                        ApplicationExitInfo.REASON_LOW_MEMORY -> "Low Memory Kill"
                        ApplicationExitInfo.REASON_PERMISSION_CHANGE -> "Permission Change"
                        ApplicationExitInfo.REASON_EXCESSIVE_RESOURCE_USAGE -> "Excessive Resource Use"
                        ApplicationExitInfo.REASON_USER_REQUESTED -> "User Closed"
                        ApplicationExitInfo.REASON_SIGNALED -> "OS Signal"
                        else -> "Exit Code ${info.reason}"
                    }
                    val desc = info.description?.takeIf { it.isNotBlank() }?.let { " — $it" }.orEmpty()
                    "[${sdf.format(Date(info.timestamp))}] $reason (${info.processName})$desc"
                }
            }
        } catch (_: Exception) {
            listOf("Unable to read historical process exit reasons.")
        }
    }

    fun analyzeImportedLogText(sourceName: String, rawText: String): ThreatEntity {
        val base = SecurityEngines.analyzeThreats(rawText)
        val androidMalwareRules = listOf(
            Triple("Dynamic DEX / Payload Loading", Regex("""(dexclassloader|pathclassloader.*assets|loaddex|dalvik\.system\.dexfile)""", RegexOption.IGNORE_CASE), 30 to "Investigate app for hidden payload loading."),
            Triple("Accessibility Abuse Pattern", Regex("""(bind_accessibility_service|performglobalaction|dispatchgesture.*overlay)""", RegexOption.IGNORE_CASE), 28 to "Audit Accessibility permissions immediately."),
            Triple("Root / Tampering Trace", Regex("""(\bmagisk\b|/system/xbin/su|selinux.*permissive|frida-server)""", RegexOption.IGNORE_CASE), 26 to "Verify OS integrity and avoid untrusted binaries."),
            Triple("SecurityException / Sandbox Probe", Regex("""(securityexception|permission denial|read_logs.*denied|unauthorized packageinstaller)""", RegexOption.IGNORE_CASE), 18 to "Inspect which package triggered repeated denials."),
            Triple("Suspicious C2 / Beacon Pattern", Regex("""(beacon|reverse shell|c2|exfil|cmd\.exe|/bin/sh -i|base64 -d)""", RegexOption.IGNORE_CASE), 34 to "Disconnect host/device from network and inspect traffic."),
        )
        var extraScore = 0
        val extraHits = mutableListOf<String>()
        val extraRecs = mutableListOf<String>()
        for ((name, rx, meta) in androidMalwareRules) {
            val hits = rx.findAll(rawText).count()
            if (hits > 0) {
                extraScore += min(meta.first + (hits - 1) * 3, 40)
                extraHits += "$name ($hits)"
                extraRecs += meta.second
            }
        }
        val combinedScore = min(100, base.riskScore + extraScore)
        val severity = when {
            combinedScore >= 75 -> "CRITICAL"
            combinedScore >= 50 -> "HIGH"
            combinedScore >= 25 -> "MEDIUM"
            else -> "LOW"
        }
        val summary = buildString {
            append("[$sourceName] ")
            if (base.riskScore == 0 && extraHits.isEmpty()) {
                append("No malicious app or intrusion signatures matched.")
            } else {
                val parts = mutableListOf<String>()
                if (base.riskScore > 0) parts += base.summary.removePrefix("Detected: ")
                parts += extraHits
                append("Detected: ${parts.joinToString(", ")}")
            }
        }
        val recs = buildList {
            if (base.riskScore > 0) add(base.recommendations)
            addAll(extraRecs)
        }.distinct().joinToString(" ").ifEmpty { "Continue routine log monitoring." }

        return ThreatEntity(
            category = extraHits.firstOrNull()?.substringBefore(" (") ?: base.category,
            riskScore = combinedScore,
            severity = severity,
            summary = summary,
            recommendations = recs,
        )
    }

    private fun shannonEntropy(input: String): Double {
        if (input.isEmpty()) return 0.0
        val counts = input.groupingBy { it }.eachCount()
        val len = input.length.toDouble()
        return -counts.values.sumOf { c ->
            val p = c / len
            p * (ln(p) / ln(2.0))
        }
    }
}
