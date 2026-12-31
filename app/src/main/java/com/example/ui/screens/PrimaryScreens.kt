package com.example.ui.screens

import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.Spacer
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.height
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.width
import androidx.compose.foundation.lazy.LazyColumn
import androidx.compose.foundation.lazy.items
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.rounded.Android
import androidx.compose.material.icons.rounded.AutoAwesome
import androidx.compose.material.icons.rounded.BugReport
import androidx.compose.material.icons.rounded.CheckCircle
import androidx.compose.material.icons.rounded.Description
import androidx.compose.material.icons.rounded.Lan
import androidx.compose.material.icons.rounded.Lock
import androidx.compose.material.icons.rounded.ManageSearch
import androidx.compose.material.icons.rounded.NotificationsActive
import androidx.compose.material.icons.rounded.Phishing
import androidx.compose.material.icons.rounded.Radar
import androidx.compose.material.icons.rounded.Security
import androidx.compose.material.icons.rounded.Settings
import androidx.compose.material.icons.rounded.Shield
import androidx.compose.material.icons.rounded.Visibility
import androidx.compose.material3.Button
import androidx.compose.material3.CircularProgressIndicator
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.OutlinedButton
import androidx.compose.material3.Switch
import androidx.compose.material3.Text
import androidx.compose.runtime.Composable
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.setValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.platform.testTag
import androidx.compose.ui.unit.dp
import com.example.ui.components.CyberCard
import com.example.ui.components.CyberTextField
import com.example.ui.components.EmptyHint
import com.example.ui.components.MetricTile
import com.example.ui.components.PostureRing
import com.example.ui.components.QuickModuleTile
import com.example.ui.components.StatusPill
import com.example.ui.components.severityColor
import com.example.ui.theme.CyberDanger
import com.example.ui.theme.CyberSky
import com.example.ui.theme.CyberSuccess
import com.example.ui.theme.CyberWarning
import com.example.viewmodel.CyberShieldViewModel
import com.example.viewmodel.DashboardUiState
import com.example.viewmodel.ShieldTab
import com.example.viewmodel.SubScreen

@Composable
fun DashboardScreen(state: DashboardUiState, vm: CyberShieldViewModel) {
    val context = LocalContext.current
    val snap = state.liveSnapshot
    val openAlerts = state.alerts.count { it.status == "open" }
    val posture = snap?.postureScore ?: (100 - (openAlerts * 8)).coerceIn(30, 100)

    LazyColumn(
        modifier = Modifier
            .fillMaxSize()
            .padding(horizontal = 16.dp),
        verticalArrangement = Arrangement.spacedBy(14.dp),
    ) {
        item { Spacer(Modifier.height(4.dp)) }

        item {
            CyberCard(borderColor = MaterialTheme.colorScheme.primary.copy(alpha = 0.55f)) {
                Row(verticalAlignment = Alignment.CenterVertically, modifier = Modifier.fillMaxWidth()) {
                    PostureRing(score = posture)
                    Spacer(Modifier.width(16.dp))
                    Column(modifier = Modifier.weight(1f), verticalArrangement = Arrangement.spacedBy(6.dp)) {
                        StatusPill(
                            if (snap?.usageAccessGranted == true) "LIVE MONITOR ACTIVE" else "LIVE DEVICE AUDIT",
                            if (snap?.usageAccessGranted == true) CyberSuccess else MaterialTheme.colorScheme.primary,
                        )
                        Text(
                            text = state.activeUser?.let { "Welcome, ${it.fullName}" } ?: "AI CyberShield",
                            style = MaterialTheme.typography.headlineSmall,
                            color = MaterialTheme.colorScheme.onSurface,
                        )
                        Text(
                            text = snap?.let { "${it.osSummary}\nPatch: ${it.securityPatch} • ${it.networkTransport} (VPN: ${if (it.vpnActive) "On" else "Off"})" }
                                ?: "Running real on-device hardware & app inspection...",
                            style = MaterialTheme.typography.bodyMedium,
                            color = MaterialTheme.colorScheme.onSurfaceVariant,
                        )
                    }
                }
                Row(horizontalArrangement = Arrangement.spacedBy(10.dp), modifier = Modifier.fillMaxWidth()) {
                    Button(
                        onClick = { vm.runRealDeviceScan(silent = false) },
                        enabled = !state.isScanning,
                        modifier = Modifier.weight(1f).testTag("run_posture_button"),
                    ) {
                        if (state.isScanning) {
                            CircularProgressIndicator(
                                color = MaterialTheme.colorScheme.onPrimary,
                                modifier = Modifier.height(18.dp).width(18.dp),
                            )
                        } else {
                            Text("Full Device Scan")
                        }
                    }
                    OutlinedButton(
                        onClick = { vm.openSubScreen(SubScreen.AUTH) },
                        modifier = Modifier.weight(1f).testTag("auth_button"),
                    ) {
                        Text(if (state.activeUser == null) "Account" else "Profile")
                    }
                }
            }
        }

        // Official Activity Monitoring & Accessibility Audit card
        item {
            val usageGranted = snap?.usageAccessGranted == true
            val a11yCount = snap?.enabledAccessibilityServices?.size ?: 0
            CyberCard(
                borderColor = if (usageGranted) CyberSuccess.copy(alpha = 0.5f) else CyberWarning.copy(alpha = 0.5f),
            ) {
                Row(verticalAlignment = Alignment.CenterVertically, horizontalArrangement = Arrangement.spacedBy(8.dp)) {
                    StatusPill(
                        if (usageGranted) "USAGE ACCESS GRANTED" else "PERMISSION NEEDED",
                        if (usageGranted) CyberSuccess else CyberWarning,
                    )
                    if (a11yCount > 0) {
                        StatusPill("$a11yCount A11Y ACTIVE", CyberWarning)
                    }
                }
                Text("App Activity & Accessibility Guard", style = MaterialTheme.typography.titleMedium)
                Text(
                    text = "For your safety, AI CyberShield never requests intrusive Accessibility screen-reading control. It uses Android's official Usage Access for app activity analysis and audits which apps currently hold Accessibility access.",
                    style = MaterialTheme.typography.bodyMedium,
                    color = MaterialTheme.colorScheme.onSurfaceVariant,
                )
                Row(horizontalArrangement = Arrangement.spacedBy(8.dp), modifier = Modifier.fillMaxWidth()) {
                    Button(
                        onClick = { com.example.security.DeviceAuditor.openUsageAccessSettings(context) },
                        modifier = Modifier.weight(1f).testTag("grant_usage_access_button"),
                    ) {
                        Text(if (usageGranted) "Usage Settings" else "Grant Activity Access")
                    }
                    OutlinedButton(
                        onClick = { com.example.security.DeviceAuditor.openAccessibilitySettings(context) },
                        modifier = Modifier.weight(1f).testTag("review_a11y_button"),
                    ) {
                        Text("Audit Accessibility")
                    }
                }
            }
        }

        item {
            Row(horizontalArrangement = Arrangement.spacedBy(10.dp), modifier = Modifier.fillMaxWidth()) {
                MetricTile("Apps Checked", "${snap?.totalVisibleAppsCount ?: state.privacyItems.size}", CyberSky, Icons.Rounded.Lock, Modifier.weight(1f)) {
                    vm.openSubScreen(SubScreen.PRIVACY)
                }
                MetricTile("Hosts", "${state.hosts.size}", MaterialTheme.colorScheme.primary, Icons.Rounded.Lan, Modifier.weight(1f)) {
                    vm.selectTab(ShieldTab.NETWORK)
                }
            }
        }
        item {
            Row(horizontalArrangement = Arrangement.spacedBy(10.dp), modifier = Modifier.fillMaxWidth()) {
                MetricTile("Threats", "${state.threats.size}", CyberWarning, Icons.Rounded.Security, Modifier.weight(1f)) {
                    vm.selectTab(ShieldTab.SCAN)
                }
                MetricTile("Open Alerts", "$openAlerts", if (openAlerts > 0) CyberDanger else CyberSuccess, Icons.Rounded.NotificationsActive, Modifier.weight(1f)) {
                    vm.selectTab(ShieldTab.MORE)
                }
            }
        }

        // Live OS & Hardware Security Checks
        if (snap != null && snap.checks.isNotEmpty()) {
            item {
                CyberCard {
                    Text("Live Device Security Checks", style = MaterialTheme.typography.titleLarge)
                    snap.checks.forEach { chk ->
                        Row(
                            verticalAlignment = Alignment.CenterVertically,
                            horizontalArrangement = Arrangement.spacedBy(8.dp),
                            modifier = Modifier.fillMaxWidth(),
                        ) {
                            StatusPill(chk.status, severityColor(chk.status))
                            Column(modifier = Modifier.weight(1f)) {
                                Text(chk.title, style = MaterialTheme.typography.titleMedium, color = MaterialTheme.colorScheme.onSurface)
                                Text(chk.detail, style = MaterialTheme.typography.bodyMedium, color = MaterialTheme.colorScheme.onSurfaceVariant)
                            }
                        }
                    }
                }
            }
        }

        // Real Recent App Activity (when Usage Access granted)
        if (snap != null && snap.recentAppActivity.isNotEmpty()) {
            item {
                CyberCard {
                    Text("Recent App Activity (24h)", style = MaterialTheme.typography.titleLarge)
                    snap.recentAppActivity.take(6).forEach { rec ->
                        Row(
                            verticalAlignment = Alignment.CenterVertically,
                            horizontalArrangement = Arrangement.spacedBy(8.dp),
                            modifier = Modifier.fillMaxWidth(),
                        ) {
                            StatusPill("${rec.foregroundMinutes}m", CyberSky)
                            Column(modifier = Modifier.weight(1f)) {
                                Text(rec.appLabel, style = MaterialTheme.typography.titleMedium)
                                Text(rec.packageName, style = MaterialTheme.typography.labelSmall, color = MaterialTheme.colorScheme.onSurfaceVariant)
                            }
                        }
                    }
                }
            }
        }

        item {
            Text("Security Modules", style = MaterialTheme.typography.titleLarge, color = MaterialTheme.colorScheme.onBackground)
        }
        item {
            val blockedCount = state.blockedIps.count { it.isBlocked }
            Row(horizontalArrangement = Arrangement.spacedBy(10.dp), modifier = Modifier.fillMaxWidth()) {
                QuickModuleTile(
                    "Auto Guard",
                    if (state.notificationAccessGranted) "Live alerts ON" else "Enable live alerts",
                    Icons.Rounded.NotificationsActive,
                    if (state.notificationAccessGranted) CyberSuccess else CyberWarning,
                    Modifier.weight(1f),
                ) {
                    vm.openSubScreen(SubScreen.SELF_DEFENSE)
                }
                QuickModuleTile(
                    "Self-Defense",
                    "$blockedCount IP(s) blocked",
                    Icons.Rounded.Security,
                    MaterialTheme.colorScheme.primary,
                    Modifier.weight(1f),
                ) {
                    vm.openSubScreen(SubScreen.SELF_DEFENSE)
                }
            }
        }
        item {
            Row(horizontalArrangement = Arrangement.spacedBy(10.dp), modifier = Modifier.fillMaxWidth()) {
                QuickModuleTile("APK & Logs", "${state.apkScans.size} APK scans", Icons.Rounded.Android, MaterialTheme.colorScheme.primary, Modifier.weight(1f)) {
                    vm.openSubScreen(SubScreen.APK_LOGS)
                }
                QuickModuleTile("Attacker View", "Exposure ${state.attackSurfaceScore}/100", Icons.Rounded.Visibility, CyberDanger, Modifier.weight(1f)) {
                    vm.openSubScreen(SubScreen.ATTACKER)
                }
            }
        }
        item {
            Row(horizontalArrangement = Arrangement.spacedBy(10.dp), modifier = Modifier.fillMaxWidth()) {
                QuickModuleTile("Phishing", "Email / Chat / URL", Icons.Rounded.Phishing, CyberWarning, Modifier.weight(1f)) {
                    vm.openSubScreen(SubScreen.PHISHING)
                }
                QuickModuleTile("Vuln Scan", "${state.vulnerabilities.size} found", Icons.Rounded.BugReport, CyberDanger, Modifier.weight(1f)) {
                    vm.openSubScreen(SubScreen.VULNERABILITIES)
                }
            }
        }
        item {
            Row(horizontalArrangement = Arrangement.spacedBy(10.dp), modifier = Modifier.fillMaxWidth()) {
                QuickModuleTile("Privacy Vault", "${state.vaultItems.size} secrets", Icons.Rounded.Lock, MaterialTheme.colorScheme.primary, Modifier.weight(1f)) {
                    vm.openSubScreen(SubScreen.PRIVACY)
                }
                QuickModuleTile("Investigator", "${state.investigations.size} cases", Icons.Rounded.ManageSearch, CyberSky, Modifier.weight(1f)) {
                    vm.openSubScreen(SubScreen.INVESTIGATOR)
                }
            }
        }

        item {
            CyberCard {
                Text("Recent Audit Feed", style = MaterialTheme.typography.titleLarge, color = MaterialTheme.colorScheme.onSurface)
                if (state.auditLogs.isEmpty()) {
                    EmptyHint(Icons.Rounded.Shield, "Audit events will appear as you run checks.")
                } else {
                    state.auditLogs.take(5).forEach { log ->
                        Row(verticalAlignment = Alignment.CenterVertically, horizontalArrangement = Arrangement.spacedBy(8.dp)) {
                            StatusPill(log.severity, severityColor(log.severity))
                            Text(log.summary, style = MaterialTheme.typography.bodyMedium, color = MaterialTheme.colorScheme.onSurfaceVariant, modifier = Modifier.weight(1f))
                        }
                    }
                }
            }
        }
        item { Spacer(Modifier.height(12.dp)) }
    }
}

@Composable
fun ThreatScanScreen(state: DashboardUiState, vm: CyberShieldViewModel) {
    var logInput by remember { mutableStateOf("") }

    LazyColumn(
        modifier = Modifier.fillMaxSize().padding(horizontal = 16.dp),
        verticalArrangement = Arrangement.spacedBy(14.dp),
    ) {
        item { Spacer(Modifier.height(4.dp)) }
        item {
            CyberCard {
                Text("AI Threat Intelligence", style = MaterialTheme.typography.titleLarge)
                Text("Analyze auth, firewall, or server logs with hybrid detection & risk scoring.", style = MaterialTheme.typography.bodyMedium, color = MaterialTheme.colorScheme.onSurfaceVariant)
                CyberTextField(logInput, { logInput = it }, "Paste security log lines", minLines = 4)
                Button(
                    onClick = { vm.analyzeThreatLogs(logInput) },
                    modifier = Modifier.fillMaxWidth().testTag("analyze_threat_button"),
                ) { Text("Analyze Logs") }
            }
        }
        item {
            Text("Investigation History (${state.threats.size})", style = MaterialTheme.typography.titleMedium, color = MaterialTheme.colorScheme.onBackground)
        }
        if (state.threats.isEmpty()) {
            item { EmptyHint(Icons.Rounded.Radar, "No log analyses yet. Paste logs above to test.") }
        } else {
            items(state.threats, key = { it.id }) { item ->
                CyberCard {
                    Row(verticalAlignment = Alignment.CenterVertically, horizontalArrangement = Arrangement.spacedBy(8.dp)) {
                        StatusPill("${item.severity} ${item.riskScore}", severityColor(item.severity))
                        Text(item.category, style = MaterialTheme.typography.titleMedium, modifier = Modifier.weight(1f))
                    }
                    Text(item.summary, style = MaterialTheme.typography.bodyMedium, color = MaterialTheme.colorScheme.onSurfaceVariant)
                    Text("Action: ${item.recommendations}", style = MaterialTheme.typography.bodyMedium, color = MaterialTheme.colorScheme.primary)
                }
            }
        }
        item { Spacer(Modifier.height(12.dp)) }
    }
}

@Composable
fun NetworkScreen(state: DashboardUiState, vm: CyberShieldViewModel) {
    var targetIp by remember { mutableStateOf("127.0.0.1") }
    var authorized by remember { mutableStateOf(false) }
    var nmapText by remember { mutableStateOf("") }

    LazyColumn(
        modifier = Modifier.fillMaxSize().padding(horizontal = 16.dp),
        verticalArrangement = Arrangement.spacedBy(14.dp),
    ) {
        item { Spacer(Modifier.height(4.dp)) }
        item {
            CyberCard {
                Text("Device Network Interfaces", style = MaterialTheme.typography.titleLarge)
                state.localInterfaces.forEach { line ->
                    Text(line, style = MaterialTheme.typography.labelMedium, color = CyberSky)
                }
                Text("Android blocks raw ARP/packet capture without root. Use authorized lab checks or Nmap XML imports.", style = MaterialTheme.typography.bodyMedium, color = MaterialTheme.colorScheme.onSurfaceVariant)
            }
        }
        item {
            CyberCard {
                Text("Authorized Lab Host Check", style = MaterialTheme.typography.titleMedium)
                CyberTextField(targetIp, { targetIp = it }, "Private or loopback IP")
                Row(verticalAlignment = Alignment.CenterVertically, modifier = Modifier.fillMaxWidth()) {
                    Text("I own/am authorized to scan this host", style = MaterialTheme.typography.bodyMedium, modifier = Modifier.weight(1f))
                    Switch(checked = authorized, onCheckedChange = { authorized = it })
                }
                Button(
                    onClick = { vm.scanAuthorizedHost(targetIp, authorized) },
                    enabled = !state.isScanning,
                    modifier = Modifier.fillMaxWidth().testTag("network_scan_button"),
                ) {
                    if (state.isScanning) CircularProgressIndicator(color = MaterialTheme.colorScheme.onPrimary, modifier = Modifier.height(18.dp).width(18.dp))
                    else Text("Scan Common Ports")
                }
            }
        }
        item {
            CyberCard {
                Text("Import Nmap XML / Text", style = MaterialTheme.typography.titleMedium)
                CyberTextField(nmapText, { nmapText = it }, "Paste Nmap output", minLines = 3)
                OutlinedButton(
                    onClick = { vm.importNmap(nmapText); nmapText = "" },
                    modifier = Modifier.fillMaxWidth().testTag("import_nmap_button"),
                ) { Text("Parse & Import Nmap") }
            }
        }
        item {
            Text("Inventory (${state.hosts.size})", style = MaterialTheme.typography.titleMedium, color = MaterialTheme.colorScheme.onBackground)
        }
        if (state.hosts.isEmpty()) {
            item { EmptyHint(Icons.Rounded.Lan, "No hosts inventoried yet.") }
        } else {
            items(state.hosts, key = { it.id }) { h ->
                CyberCard {
                    Row(verticalAlignment = Alignment.CenterVertically, horizontalArrangement = Arrangement.spacedBy(8.dp)) {
                        StatusPill(h.source, MaterialTheme.colorScheme.primary)
                        Text(h.ipAddress, style = MaterialTheme.typography.titleMedium, modifier = Modifier.weight(1f))
                    }
                    Text("Host: ${h.hostname} • Open: ${h.openPorts}", style = MaterialTheme.typography.labelMedium, color = CyberSky)
                    Text(h.notes, style = MaterialTheme.typography.bodyMedium, color = MaterialTheme.colorScheme.onSurfaceVariant)
                }
            }
        }
        item { Spacer(Modifier.height(12.dp)) }
    }
}

@Composable
fun AssistantScreen(state: DashboardUiState, vm: CyberShieldViewModel) {
    var prompt by remember { mutableStateOf("") }
    var doc by remember { mutableStateOf("") }

    LazyColumn(
        modifier = Modifier.fillMaxSize().padding(horizontal = 16.dp),
        verticalArrangement = Arrangement.spacedBy(12.dp),
    ) {
        item { Spacer(Modifier.height(4.dp)) }
        item {
            CyberCard(borderColor = MaterialTheme.colorScheme.primary.copy(alpha = 0.5f)) {
                Row(verticalAlignment = Alignment.CenterVertically, horizontalArrangement = Arrangement.spacedBy(8.dp)) {
                    StatusPill("INJECTION SHIELD ON", MaterialTheme.colorScheme.primary)
                    StatusPill("OFFLINE", CyberSky)
                }
                Text("Private AI Cyber Assistant", style = MaterialTheme.typography.titleLarge)
                CyberTextField(prompt, { prompt = it }, "Ask about Nmap, CVEs, phishing, logs...")
                CyberTextField(doc, { doc = it }, "Optional untrusted document snippet", minLines = 2)
                Button(
                    onClick = { vm.askAssistant(prompt, doc); prompt = "" },
                    modifier = Modifier.fillMaxWidth().testTag("ask_ai_button"),
                ) { Text("Ask Assistant") }
            }
        }
        if (state.assistantMessages.isEmpty()) {
            item { EmptyHint(Icons.Rounded.AutoAwesome, "Ask a cybersecurity question to start an offline thread.") }
        } else {
            items(state.assistantMessages, key = { it.id }) { msg ->
                CyberCard(
                    containerColor = if (msg.isUser) MaterialTheme.colorScheme.surfaceVariant else MaterialTheme.colorScheme.surface,
                    borderColor = if (msg.injectionFlagged) CyberWarning else MaterialTheme.colorScheme.outline.copy(alpha = 0.6f),
                ) {
                    StatusPill(if (msg.isUser) "YOU" else "CYBERSHIELD AI", if (msg.isUser) CyberSky else MaterialTheme.colorScheme.primary)
                    Text(msg.content, style = MaterialTheme.typography.bodyMedium, color = MaterialTheme.colorScheme.onSurface)
                }
            }
        }
        item { Spacer(Modifier.height(12.dp)) }
    }
}

@Composable
fun OpsAndReportsScreen(state: DashboardUiState, vm: CyberShieldViewModel) {
    val context = LocalContext.current

    LazyColumn(
        modifier = Modifier.fillMaxSize().padding(horizontal = 16.dp),
        verticalArrangement = Arrangement.spacedBy(14.dp),
    ) {
        item { Spacer(Modifier.height(4.dp)) }
        item {
            CyberCard {
                Text("Reports & Automation", style = MaterialTheme.typography.titleLarge)
                Row(horizontalArrangement = Arrangement.spacedBy(10.dp), modifier = Modifier.fillMaxWidth()) {
                    Button(onClick = { vm.runRealDeviceScan(silent = false) }, modifier = Modifier.weight(1f)) { Text("Full Scan") }
                    OutlinedButton(onClick = { vm.shareSecurityReport(context) }, modifier = Modifier.weight(1f).testTag("export_report_button")) {
                        Text("Export Report")
                    }
                }
                OutlinedButton(onClick = { vm.openSubScreen(SubScreen.SETTINGS) }, modifier = Modifier.fillMaxWidth()) {
                    Text("Settings & OLED Theme")
                }
            }
        }
        item {
            Text("Security Alerts (${state.alerts.size})", style = MaterialTheme.typography.titleMedium, color = MaterialTheme.colorScheme.onBackground)
        }
        if (state.alerts.isEmpty()) {
            item { EmptyHint(Icons.Rounded.CheckCircle, "No alerts open.") }
        } else {
            items(state.alerts, key = { it.id }) { alert ->
                CyberCard {
                    Row(verticalAlignment = Alignment.CenterVertically, horizontalArrangement = Arrangement.spacedBy(8.dp)) {
                        StatusPill(alert.status, if (alert.status == "open") CyberWarning else CyberSuccess)
                        Text(alert.title, style = MaterialTheme.typography.titleMedium, modifier = Modifier.weight(1f))
                    }
                    Text(alert.detail, style = MaterialTheme.typography.bodyMedium, color = MaterialTheme.colorScheme.onSurfaceVariant)
                    if (alert.status == "open") {
                        OutlinedButton(onClick = { vm.resolveAlert(alert.id) }, modifier = Modifier.fillMaxWidth()) {
                            Text("Confirm & Resolve")
                        }
                    }
                }
            }
        }
        item { Spacer(Modifier.height(12.dp)) }
    }
}
