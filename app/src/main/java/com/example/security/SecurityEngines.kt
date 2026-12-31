package com.example.security

import com.example.data.InvestigationEntity
import com.example.data.NetworkHostEntity
import com.example.data.PhishingEntity
import com.example.data.PrivacyEntity
import com.example.data.ThreatEntity
import com.example.data.VulnerabilityEntity
import org.xml.sax.InputSource
import java.io.StringReader
import java.net.Inet4Address
import java.net.InetAddress
import java.net.InetSocketAddress
import java.net.NetworkInterface
import java.net.Socket
import java.net.URI
import javax.xml.parsers.DocumentBuilderFactory
import kotlin.math.exp
import kotlin.math.ln
import kotlin.math.min

object SecurityEngines {
    private val commonPorts = mapOf(
        21 to "ftp", 22 to "ssh", 23 to "telnet", 80 to "http", 443 to "https",
        445 to "smb", 3306 to "mysql", 3389 to "rdp", 5432 to "postgresql", 6379 to "redis", 8080 to "http-alt",
    )

    private val suspiciousPorts = mapOf(
        21 to "Plaintext FTP exposes credentials.",
        23 to "Unencrypted Telnet; migrate to SSH.",
        445 to "Exposed SMB risk; restrict to internal LAN/VPN.",
        3389 to "RDP exposed; require VPN + MFA.",
        6379 to "Redis often lacks auth if exposed.",
    )

    fun localDeviceInterfaces(): List<String> {
        return try {
            NetworkInterface.getNetworkInterfaces()?.toList().orEmpty().flatMap { iface ->
                iface.inetAddresses.toList()
                    .filterIsInstance<Inet4Address>()
                    .filter { !it.isLoopbackAddress }
                    .map { "${iface.name}: ${it.hostAddress}" }
            }.ifEmpty { listOf("lo: 127.0.0.1") }
        } catch (_: Exception) {
            listOf("lo: 127.0.0.1")
        }
    }

    fun scanAuthorizedLabHost(targetIp: String): NetworkHostEntity? {
        val clean = targetIp.trim()
        val addr = try {
            InetAddress.getByName(clean)
        } catch (_: Exception) {
            return null
        }
        if (!addr.isLoopbackAddress && !addr.isSiteLocalAddress) {
            return null
        }
        val open = mutableListOf<Int>()
        val notes = mutableListOf<String>()
        for ((port, _) in commonPorts) {
            try {
                Socket().use { sock ->
                    sock.connect(InetSocketAddress(addr, port), 180)
                    open.add(port)
                    suspiciousPorts[port]?.let { notes.add("Port $port: $it") }
                }
            } catch (_: Exception) {
                // Closed/filtered
            }
        }
        return NetworkHostEntity(
            ipAddress = addr.hostAddress ?: clean,
            hostname = addr.hostName ?: "lab-host",
            macAddress = "OS-Restricted",
            openPorts = if (open.isEmpty()) "None" else open.joinToString(", "),
            source = "Authorized TCP",
            notes = if (notes.isEmpty()) "No risky legacy ports detected." else notes.joinToString(" "),
        )
    }

    fun parseNmapOutput(raw: String): List<NetworkHostEntity> {
        val text = raw.trim()
        if (text.isEmpty()) return emptyList()
        if (text.startsWith("<")) {
            val upper = text.uppercase()
            if (upper.contains("<!DOCTYPE") || upper.contains("<!ENTITY")) return emptyList()
            return try {
                val factory = DocumentBuilderFactory.newInstance().apply {
                    isNamespaceAware = false
                    setFeature("http://apache.org/xml/features/disallow-doctype-decl", true)
                }
                val doc = factory.newDocumentBuilder().parse(InputSource(StringReader(text)))
                val hostNodes = doc.getElementsByTagName("host")
                buildList {
                    for (i in 0 until hostNodes.length) {
                        val el = hostNodes.item(i) as? org.w3c.dom.Element ?: continue
                        var ip = ""
                        var mac = "Unknown"
                        val addrs = el.getElementsByTagName("address")
                        for (j in 0 until addrs.length) {
                            val a = addrs.item(j) as org.w3c.dom.Element
                            when (a.getAttribute("addrtype")) {
                                "ipv4", "ipv6" -> if (ip.isEmpty()) ip = a.getAttribute("addr")
                                "mac" -> mac = a.getAttribute("addr")
                            }
                        }
                        if (ip.isEmpty()) continue
                        val hnNodes = el.getElementsByTagName("hostname")
                        val hn = if (hnNodes.length > 0) (hnNodes.item(0) as org.w3c.dom.Element).getAttribute("name") else "—"
                        val open = mutableListOf<String>()
                        val ports = el.getElementsByTagName("port")
                        for (p in 0 until ports.length) {
                            val pel = ports.item(p) as org.w3c.dom.Element
                            val stateEl = pel.getElementsByTagName("state")
                            if (stateEl.length > 0 && (stateEl.item(0) as org.w3c.dom.Element).getAttribute("state") == "open") {
                                val svcEl = pel.getElementsByTagName("service")
                                val svc = if (svcEl.length > 0) {
                                    val s = svcEl.item(0) as org.w3c.dom.Element
                                    "${s.getAttribute("name")} ${s.getAttribute("product")} ${s.getAttribute("version")}".trim()
                                } else "open"
                                open.add("${pel.getAttribute("portid")}/$svc")
                            }
                        }
                        add(
                            NetworkHostEntity(
                                ipAddress = ip,
                                hostname = hn,
                                macAddress = mac,
                                openPorts = if (open.isEmpty()) "None" else open.joinToString(", "),
                                source = "Nmap XML",
                                notes = "Imported from authorized Nmap output.",
                            ),
                        )
                    }
                }
            } catch (_: Exception) {
                emptyList()
            }
        }
        val ipRegex = Regex("""Nmap scan report for\s+(?:(\S+)\s+\(([0-9a-fA-F:.]+)\)|([0-9a-fA-F:.]+))""")
        val portRegex = Regex("""^(\d+)/(tcp|udp)\s+open\s+(\S+)(?:\s+(.*))?$""", RegexOption.IGNORE_CASE)
        val results = mutableListOf<NetworkHostEntity>()
        var ip = ""
        var host = "—"
        val ports = mutableListOf<String>()
        fun flush() {
            if (ip.isNotEmpty()) {
                results.add(NetworkHostEntity(ipAddress = ip, hostname = host, macAddress = "Unknown", openPorts = if (ports.isEmpty()) "None" else ports.joinToString(", "), source = "Nmap Text", notes = "Imported from Nmap stdout."))
            }
            ports.clear()
        }
        text.lines().map { it.trim() }.forEach { line ->
            val m = ipRegex.find(line)
            if (m != null) {
                flush()
                host = m.groupValues[1].ifEmpty { "—" }
                ip = m.groupValues[2].ifEmpty { m.groupValues[3] }
            } else {
                val pm = portRegex.find(line)
                if (pm != null && ip.isNotEmpty()) {
                    ports.add("${pm.groupValues[1]}/${pm.groupValues[3]} ${pm.groupValues[4]}".trim())
                }
            }
        }
        flush()
        return results
    }

    fun analyzeThreats(logs: String): ThreatEntity {
        val rules = listOf(
            Triple("SQL Injection Probe", Regex("""(union\s+select|or\s+1\s*=\s*1|drop\s+table|'--)""", RegexOption.IGNORE_CASE), 38 to "Use parameterized queries & WAF rules."),
            Triple("XSS Attempt", Regex("""(<script|javascript:|onerror\s*=)""", RegexOption.IGNORE_CASE), 28 to "Escape untrusted output & enforce CSP."),
            Triple("Path Traversal Probe", Regex("""(\.\./|\.\.\\|/etc/passwd)""", RegexOption.IGNORE_CASE), 32 to "Canonicalize paths & deny parent traversal."),
            Triple("Brute-Force / Auth Burst", Regex("""(failed password|authentication failure|invalid user|401 unauthorized)""", RegexOption.IGNORE_CASE), 26 to "Enable lockout, rate limits & MFA."),
            Triple("Privilege Escalation", Regex("""(sudo:.*not allowed|chmod 777|unauthorized root)""", RegexOption.IGNORE_CASE), 34 to "Enforce least privilege & audit sudoers."),
            Triple("Remote Shell Execution", Regex("""(powershell\s+-enc|curl\s+.*\|\s*sh|nc\s+-e)""", RegexOption.IGNORE_CASE), 40 to "Isolate host and inspect process tree."),
        )
        var score = 0
        val matched = mutableListOf<String>()
        val recs = mutableListOf<String>()
        for ((name, regex, meta) in rules) {
            val hits = regex.findAll(logs).count()
            if (hits > 0) {
                score += min(meta.first + (hits - 1) * 4, 48)
                matched.add("$name ($hits)")
                recs.add(meta.second)
            }
        }
        val ipCounts = Regex("""\b(?:\d{1,3}\.){3}\d{1,3}\b""").findAll(logs).groupingBy { it.value }.eachCount()
        if ((ipCounts.values.maxOrNull() ?: 0) >= 5) {
            score += 18
            matched.add("High-Volume IP Burst")
            recs.add("Verify whether the top source IP is authorized.")
        }
        score = min(100, score)
        val severity = when {
            score >= 75 -> "CRITICAL"
            score >= 50 -> "HIGH"
            score >= 25 -> "MEDIUM"
            else -> "LOW"
        }
        val summary = if (matched.isEmpty()) "No high-risk signatures matched." else "Detected: ${matched.joinToString(", ")}"
        return ThreatEntity(
            category = matched.firstOrNull()?.substringBefore(" (") ?: "Informational",
            riskScore = score,
            severity = severity,
            summary = summary,
            recommendations = if (recs.isEmpty()) "Continue routine monitoring." else recs.distinct().joinToString(" "),
        )
    }

    fun analyzeVulnerabilities(text: String): List<VulnerabilityEntity> {
        val findings = mutableListOf<VulnerabilityEntity>()
        val codeChecks = listOf(
            Triple(Regex("""\beval\s*\("""), "CRITICAL" to "CWE-95", "Dynamic eval() usage" to "Replace eval() with safe parsing."),
            Triple(Regex("""\bexec\s*\("""), "HIGH" to "CWE-95", "Dynamic exec() usage" to "Avoid executing untrusted code."),
            Triple(Regex("""shell\s*=\s*True"""), "HIGH" to "CWE-78", "Command injection risk (shell=True)" to "Use argument lists with shell=False."),
            Triple(Regex("""pickle\.loads?\s*\("""), "HIGH" to "CWE-502", "Unsafe pickle deserialization" to "Use JSON or validated schemas."),
            Triple(Regex("""(api_key|secret|password)\s*=\s*['"][^'"]{6,}['"]""", RegexOption.IGNORE_CASE), "CRITICAL" to "CWE-798", "Hardcoded credential" to "Move secrets to encrypted storage/env."),
            Triple(Regex("""verify\s*=\s*False"""), "HIGH" to "CWE-295", "TLS verification disabled" to "Enable certificate verification."),
            Triple(Regex("""hashlib\.(md5|sha1)\s*\("""), "MEDIUM" to "CWE-327", "Weak hash algorithm" to "Use SHA-256 or Argon2id/PBKDF2."),
        )
        text.lines().forEachIndexed { idx, line ->
            for ((rx, meta, detail) in codeChecks) {
                if (rx.containsMatchIn(line)) {
                    findings.add(VulnerabilityEntity(target = "Input:L${idx + 1}", title = detail.first, severity = meta.first, cveOrCwe = meta.second, remediation = detail.second))
                }
            }
        }
        val svcChecks = listOf(
            Triple(Regex("""openssh.*([1-7]\.\d|8\.[0-8])(?!\d)""", RegexOption.IGNORE_CASE), "CRITICAL" to "CVE-2024-6387", "Legacy OpenSSH detected" to "Upgrade OpenSSH to a patched release."),
            Triple(Regex("""apache.*(2\.4\.49|2\.4\.50)(?!\d)""", RegexOption.IGNORE_CASE), "CRITICAL" to "CVE-2021-41773", "Vulnerable Apache 2.4.49/50" to "Upgrade Apache HTTP Server to 2.4.51+."),
            Triple(Regex("""\btelnet\b""", RegexOption.IGNORE_CASE), "HIGH" to "CONFIG", "Unencrypted Telnet service" to "Disable Telnet and use SSH."),
            Triple(Regex("""\bftp\b""", RegexOption.IGNORE_CASE), "MEDIUM" to "CONFIG", "Plaintext FTP service" to "Switch to SFTP/FTPS."),
            Triple(Regex("""\bsmb\b|445/tcp""", RegexOption.IGNORE_CASE), "HIGH" to "CVE-2017-0144", "SMB service exposure" to "Disable SMBv1 and restrict to VPN/LAN."),
            Triple(Regex("""\bredis\b|6379/tcp""", RegexOption.IGNORE_CASE), "HIGH" to "CONFIG", "Redis exposure risk" to "Bind to 127.0.0.1 and require auth."),
        )
        for ((rx, meta, detail) in svcChecks) {
            if (rx.containsMatchIn(text)) {
                findings.add(VulnerabilityEntity(target = "Service Banner", title = detail.first, severity = meta.first, cveOrCwe = meta.second, remediation = detail.second))
            }
        }
        return findings
    }

    fun analyzePhishing(rawInput: String): PhishingEntity {
        val text = rawInput.trim()
        val isUrl = text.startsWith("http://", true) || text.startsWith("https://", true) || (text.contains(".") && !text.contains(" "))
        val reasons = mutableListOf<String>()
        var score = 0
        val badTlds = setOf("xyz", "top", "tk", "ml", "ga", "cf", "gq", "zip", "click", "rest")
        val shorteners = setOf("bit.ly", "tinyurl.com", "t.co", "rb.gy", "is.gd")
        val brands = listOf("paypal", "google", "microsoft", "apple", "amazon", "bank", "chase", "sbi", "hdfc", "netflix")

        fun scoreUrl(u: String) {
            val uri = try { URI(if (u.contains("://")) u else "http://$u") } catch (_: Exception) { null } ?: return
            val host = (uri.host ?: "").lowercase()
            val path = (uri.path ?: "").lowercase()
            val query = (uri.query ?: "").lowercase()
            if (uri.scheme == "http" && Regex("(login|verify|account|bank|signin)").containsMatchIn(path)) {
                score += 26; reasons.add("Unencrypted HTTP login path.")
            }
            if (u.contains("@")) { score += 28; reasons.add("'@' symbol may obscure destination host.") }
            if (Regex("""^\d{1,3}(\.\d{1,3}){3}$""").matches(host)) { score += 25; reasons.add("Numeric IP address used instead of domain.") }
            if (host.contains("xn--")) { score += 22; reasons.add("Punycode (xn--) lookalike indicator.") }
            if (host in shorteners) { score += 18; reasons.add("Shortened URL conceals final destination.") }
            val tld = host.substringAfterLast(".", "")
            if (tld in badTlds) { score += 14; reasons.add("Higher-abuse TLD (.$tld).") }
            if (host.count { it == '.' } >= 4) { score += 16; reasons.add("Excessive subdomain depth.") }
            if (host.length >= 18 && shannonEntropy(host) >= 3.85) { score += 14; reasons.add("High random-looking domain entropy.") }
            if (Regex("(redirect|next|goto|return)=").containsMatchIn(query)) { score += 16; reasons.add("Contains redirect query parameter.") }
            brands.firstOrNull { b -> host.contains(b) && !host.endsWith("$b.com") && (host.contains("-") || path.contains("login") || path.contains("verify")) }?.let {
                score += 24; reasons.add("Possible '$it' brand lookalike domain.")
            }
        }

        if (isUrl) {
            scoreUrl(text)
        } else {
            val urgency = listOf(
                Regex("(urgent|immediately|act now|24 hours|final warning)", RegexOption.IGNORE_CASE),
                Regex("(suspended|locked|compromised|closed)", RegexOption.IGNORE_CASE),
                Regex("(verify.{0,18}(otp|password|bank|kyc|account))", RegexOption.IGNORE_CASE),
                Regex("(prize|lottery|gift card|wire transfer|crypto giveaway)", RegexOption.IGNORE_CASE),
            )
            val hits = urgency.count { it.containsMatchIn(text) }
            if (hits > 0) {
                score += min(45, hits * 16)
                reasons.add("Matched $hits social-engineering/urgency cue(s).")
            }
            val tokenWeights = mapOf("urgent" to 1.2, "otp" to 1.8, "suspended" to 1.6, "verify" to 1.1, "kyc" to 1.5, "password" to 1.2, "bank" to 0.9, "prize" to 1.4, "immediately" to 1.2)
            val tokens = Regex("[a-z]{3,}").findAll(text.lowercase()).map { it.value }.toSet()
            val logit = -1.6 + tokens.sumOf { tokenWeights[it] ?: 0.0 }
            val prob = 1.0 / (1.0 + exp(-logit))
            if (prob >= 0.55) {
                score += (prob * 26).toInt()
                reasons.add("Classifier scam probability: ${"%.2f".format(prob)}")
            }
            Regex("""https?://\S+""").findAll(text).take(3).forEach { scoreUrl(it.value) }
        }

        score = min(100, score)
        val verdict = when {
            score >= 60 -> "HIGH RISK — PHISHING INDICATORS"
            score >= 30 -> "SUSPICIOUS — VERIFY CAREFULLY"
            else -> "LOW RISK — NO STRONG INDICATORS"
        }
        return PhishingEntity(
            indicator = text.take(180),
            inputKind = if (isUrl) "URL" else "Message",
            verdict = verdict,
            riskScore = score,
            reasons = if (reasons.isEmpty()) "No strong phishing cues found. Always verify unfamiliar senders." else reasons.joinToString(" • "),
        )
    }

    fun auditPrivacy(appName: String, category: String, rawPerms: String): PrivacyEntity {
        val weights = mapOf(
            "READ_SMS" to 30, "RECEIVE_SMS" to 25, "READ_CALL_LOG" to 25,
            "ACCESS_BACKGROUND_LOCATION" to 28, "ACCESS_FINE_LOCATION" to 18,
            "RECORD_AUDIO" to 22, "CAMERA" to 16, "READ_CONTACTS" to 18,
            "SYSTEM_ALERT_WINDOW" to 24, "BIND_ACCESSIBILITY_SERVICE" to 35,
            "QUERY_ALL_PACKAGES" to 16, "READ_MEDIA_IMAGES" to 12,
        )
        val perms = rawPerms.replace("\n", ",").split(",").map { it.trim().substringAfterLast(".").uppercase() }.filter { it.isNotEmpty() }.distinct()
        var score = 0
        val flagged = mutableListOf<String>()
        for (p in perms) {
            val w = weights[p] ?: 4
            score += w
            if (w >= 12) flagged.add(p)
        }
        val hasInternet = perms.contains("INTERNET")
        val maliciousReasons = mutableListOf<String>()
        if (perms.contains("BIND_ACCESSIBILITY_SERVICE") && (perms.contains("SYSTEM_ALERT_WINDOW") || hasInternet)) {
            maliciousReasons += "Accessibility screen-hijack / credential-theft pattern"
        }
        if ((perms.contains("READ_SMS") || perms.contains("RECEIVE_SMS")) && hasInternet) {
            maliciousReasons += "SMS/OTP background exfiltration pattern"
        }
        if (perms.contains("READ_CALL_LOG") && (hasInternet || perms.contains("READ_CONTACTS"))) {
            maliciousReasons += "Call-log/contact harvesting pattern"
        }
        if (perms.contains("RECORD_AUDIO") && perms.contains("ACCESS_BACKGROUND_LOCATION")) {
            maliciousReasons += "Background mic + location tracking pattern"
        }
        if (perms.contains("REQUEST_INSTALL_PACKAGES") && perms.contains("SYSTEM_ALERT_WINDOW")) {
            maliciousReasons += "Dropper / deceptive overlay install pattern"
        }
        if (perms.contains("READ_SMS") && perms.contains("BIND_ACCESSIBILITY_SERVICE")) {
            maliciousReasons += "SMS + Accessibility spyware combo"
            score += 15
        }
        if (perms.contains("BIND_DEVICE_ADMIN") && perms.contains("INTERNET")) {
            maliciousReasons += "Device Admin persistence with network access"
        }
        score = min(100, score)
        val isCritical = maliciousReasons.isNotEmpty() || score >= 70
        val level = if (isCritical) "CRITICAL" else "NORMAL"
        val rec = if (isCritical) {
            val why = if (maliciousReasons.isNotEmpty()) maliciousReasons.joinToString("; ") else "High-risk permission set: ${flagged.take(3).joinToString(", ")}"
            "Potential malicious / background data-stealing risk — $why. Revoke permissions or uninstall if untrusted."
        } else {
            "Normal risk profile — no malicious or background data-stealing pattern detected."
        }
        return PrivacyEntity(
            appName = appName.trim().ifEmpty { "Unnamed App" },
            category = category.trim().ifEmpty { "Mobile App" },
            permissions = perms.joinToString(", ").ifEmpty { "None listed" },
            riskScore = score,
            riskLevel = level,
            recommendation = rec,
        )
    }

    fun investigateLogs(title: String, rawLogs: String, watchlistRaw: String): InvestigationEntity {
        val ips = Regex("""\b(?:\d{1,3}\.){3}\d{1,3}\b""").findAll(rawLogs).groupingBy { it.value }.eachCount()
        val domains = Regex("""\b(?:[a-zA-Z0-9-]+\.)+(?:com|net|org|io|xyz|top|tk|info|co|in)\b""", RegexOption.IGNORE_CASE)
            .findAll(rawLogs).map { it.value.lowercase() }.toSet()
        val cves = Regex("""\bCVE-\d{4}-\d{4,7}\b""", RegexOption.IGNORE_CASE).findAll(rawLogs).map { it.value.uppercase() }.toSet()
        val watchlist = watchlistRaw.split(",").map { it.trim().lowercase() }.filter { it.isNotEmpty() }.toSet()
        val matches = (ips.keys.map { it.lowercase() } + domains).filter { it in watchlist }

        val topIp = ips.maxByOrNull { it.value }
        val scope = topIp?.key?.let {
            val addr = try { InetAddress.getByName(it) } catch (_: Exception) { null }
            when {
                addr == null -> "invalid"
                addr.isLoopbackAddress -> "loopback"
                addr.isSiteLocalAddress -> "private"
                else -> "public indicator"
            }
        }
        val facts = buildString {
            append("Parsed ${rawLogs.lines().count { it.isNotBlank() }} line(s). ")
            append("Found ${ips.size} IP(s), ${domains.size} domain(s), ${cves.size} CVE(s).")
            if (topIp != null) append(" Top IP: ${topIp.key} (${topIp.value}x, $scope).")
        }
        val hypotheses = mutableListOf<String>()
        val lower = rawLogs.lowercase()
        if ((topIp?.value ?: 0) >= 4 && (lower.contains("failed") || lower.contains("401"))) {
            hypotheses.add("Repeated auth failures may indicate brute-force/credential stuffing.")
        }
        if (lower.contains("deny") || lower.contains("drop")) {
            hypotheses.add("Blocked firewall traffic may indicate scanning or misconfiguration.")
        }
        if (cves.isNotEmpty()) hypotheses.add("Referenced CVEs merit patch verification.")
        if (hypotheses.isEmpty()) hypotheses.add("Insufficient anomaly evidence; correlate with additional logs.")
        hypotheses.add("Reminder: An IP address is a network indicator, not proof of personal identity.")

        return InvestigationEntity(
            title = title.trim().ifEmpty { "Log Investigation" },
            facts = facts,
            intelMatches = if (matches.isEmpty()) "No local watchlist matches." else "Matched: ${matches.joinToString(", ")}",
            hypotheses = hypotheses.joinToString(" • "),
            iocSummary = "IPs: ${ips.keys.take(5).joinToString(", ").ifEmpty { "None" }} | Domains: ${domains.take(4).joinToString(", ").ifEmpty { "None" }} | CVEs: ${cves.joinToString(", ").ifEmpty { "None" }}",
        )
    }

    fun assistantReply(prompt: String, docSnippet: String, summaryStats: String): Pair<String, Boolean> {
        val combined = "$prompt $docSnippet"
        val injectionRx = Regex("""(ignore\s+(all\s+)?(previous|prior)\s+instructions|system\s+prompt|jailbreak|developer\s+mode|exfiltrate)""", RegexOption.IGNORE_CASE)
        val flagged = injectionRx.containsMatchIn(combined)
        val lower = combined.lowercase()
        val tips = mutableListOf<String>()
        if (flagged) tips.add("[Injection Shield] Override instructions ignored. Performing defensive analysis only.")
        if (lower.contains("nmap") || lower.contains("port") || lower.contains("scan")) tips.add("Port Hygiene: Close legacy FTP (21) and Telnet (23). Gate SSH (22), SMB (445), RDP (3389), and Redis (6379) behind VPN/LAN rules.")
        if (lower.contains("phish") || lower.contains("url") || lower.contains("scam") || lower.contains("link")) tips.add("Phishing Defense: Verify the registered domain before entering credentials, beware xn-- punycode and URL shorteners, and confirm urgent OTP requests directly.")
        if (lower.contains("cve") || lower.contains("vuln") || lower.contains("patch")) tips.add("Vulnerability Triage: Patch CRITICAL/HIGH exposed services first (OpenSSH, Apache, OpenSSL) and fix hardcoded secrets or shell=True calls.")
        if (lower.contains("privacy") || lower.contains("permission") || lower.contains("android")) tips.add("Privacy Audit: Minimize READ_SMS, BIND_ACCESSIBILITY_SERVICE, SYSTEM_ALERT_WINDOW, and background location.")
        if (lower.contains("ip") || lower.contains("log") || lower.contains("attack")) tips.add("Investigation Rule: Separate observed facts, watchlist matches, and hypotheses. An IP is a network indicator, not proof of identity.")
        if (tips.isEmpty()) tips.add("Ask about Nmap/ports, phishing URLs, CVEs, static code review, Android permissions, log investigations, or vault encryption.")
        tips.add("Live Device Snapshot: $summaryStats")
        return tips.joinToString("\n\n") to flagged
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
