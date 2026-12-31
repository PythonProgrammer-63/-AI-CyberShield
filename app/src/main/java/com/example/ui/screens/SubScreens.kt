package com.example.ui.screens

import androidx.activity.compose.BackHandler
import androidx.activity.compose.rememberLauncherForActivityResult
import androidx.activity.result.contract.ActivityResultContracts
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.Spacer
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.height
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.lazy.LazyColumn
import androidx.compose.foundation.lazy.LazyRow
import androidx.compose.foundation.lazy.items
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.automirrored.rounded.ArrowBack
import androidx.compose.material.icons.rounded.BugReport
import androidx.compose.material.icons.rounded.ContentPaste
import androidx.compose.material.icons.rounded.Description
import androidx.compose.material.icons.rounded.Lock
import androidx.compose.material.icons.rounded.ManageSearch
import androidx.compose.material.icons.rounded.Phishing
import androidx.compose.material3.Button
import androidx.compose.material3.FilterChip
import androidx.compose.material3.Icon
import androidx.compose.material3.IconButton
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
import androidx.compose.ui.platform.LocalClipboardManager
import androidx.compose.ui.platform.testTag
import androidx.compose.ui.unit.dp
import com.example.ui.components.CyberCard
import com.example.ui.components.CyberTextField
import com.example.ui.components.EmptyHint
import com.example.ui.components.StatusPill
import com.example.ui.components.severityColor
import com.example.ui.theme.CyberDanger
import com.example.ui.theme.CyberSky
import com.example.ui.theme.CyberSuccess
import com.example.ui.theme.CyberWarning
import com.example.viewmodel.CyberShieldViewModel
import com.example.viewmodel.DashboardUiState

@Composable
private fun SubScreenHeader(title: String, onBack: () -> Unit) {
    Row(verticalAlignment = Alignment.CenterVertically, modifier = Modifier.fillMaxWidth().padding(vertical = 4.dp)) {
        IconButton(onClick = onBack) {
            Icon(Icons.AutoMirrored.Rounded.ArrowBack, contentDescription = "Back", tint = MaterialTheme.colorScheme.onBackground)
        }
        Text(title, style = MaterialTheme.typography.headlineSmall, color = MaterialTheme.colorScheme.onBackground)
    }
}

@Composable
fun AuthSubScreen(state: DashboardUiState, vm: CyberShieldViewModel) {
    BackHandler { vm.closeSubScreen() }
    var isRegister by remember { mutableStateOf(false) }
    var fullName by remember { mutableStateOf("") }
    var username by remember { mutableStateOf("") }
    var email by remember { mutableStateOf("") }
    var password by remember { mutableStateOf("") }

    LazyColumn(modifier = Modifier.fillMaxSize().padding(horizontal = 16.dp), verticalArrangement = Arrangement.spacedBy(12.dp)) {
        item { SubScreenHeader("Local Account", vm::closeSubScreen) }
        if (state.activeUser != null) {
            item {
                CyberCard {
                    StatusPill("AUTHENTICATED", CyberSuccess)
                    Text(state.activeUser.fullName, style = MaterialTheme.typography.titleLarge)
                    Text("@${state.activeUser.username} • ${state.activeUser.email}", style = MaterialTheme.typography.bodyMedium, color = MaterialTheme.colorScheme.onSurfaceVariant)
                    Text("Protected by PBKDF2-HMAC-SHA256 (100,000 iterations).", style = MaterialTheme.typography.labelMedium, color = CyberSky)
                    Button(onClick = { vm.signOut() }, modifier = Modifier.fillMaxWidth()) { Text("Sign Out") }
                }
            }
        } else {
            item {
                CyberCard {
                    Text(if (isRegister) "Create Local Account" else "Sign In", style = MaterialTheme.typography.titleLarge)
                    if (isRegister) {
                        CyberTextField(fullName, { fullName = it }, "Full Name")
                        CyberTextField(email, { email = it }, "Email Address")
                    }
                    CyberTextField(username, { username = it }, if (isRegister) "Username" else "Username or Email")
                    CyberTextField(password, { password = it }, "Password (8+ chars)", isPassword = true)
                    Button(
                        onClick = {
                            if (isRegister) vm.registerAccount(fullName, username, email, password)
                            else vm.loginAccount(username, password)
                        },
                        modifier = Modifier.fillMaxWidth(),
                    ) { Text(if (isRegister) "Create Account" else "Sign In") }
                    OutlinedButton(onClick = { isRegister = !isRegister }, modifier = Modifier.fillMaxWidth()) {
                        Text(if (isRegister) "Already have an account? Sign In" else "New here? Create Account")
                    }
                }
            }
        }
        item { Spacer(Modifier.height(12.dp)) }
    }
}

@Composable
fun PhishingSubScreen(state: DashboardUiState, vm: CyberShieldViewModel) {
    BackHandler { vm.closeSubScreen() }
    val clipboard = LocalClipboardManager.current
    val channels = listOf("Auto", "Email", "WhatsApp", "Instagram", "SMS")
    var selectedChannel by remember { mutableStateOf("Auto") }
    var indicator by remember { mutableStateOf("") }

    val msgPicker = rememberLauncherForActivityResult(ActivityResultContracts.OpenDocument()) { uri ->
        if (uri != null) vm.importMessageFileUri(uri, selectedChannel)
    }

    LazyColumn(modifier = Modifier.fillMaxSize().padding(horizontal = 16.dp), verticalArrangement = Arrangement.spacedBy(12.dp)) {
        item { SubScreenHeader("Email, Chat & Link Guard", vm::closeSubScreen) }
        item {
            CyberCard {
                Text("Channel", style = MaterialTheme.typography.labelMedium, color = MaterialTheme.colorScheme.onSurfaceVariant)
                LazyRow(horizontalArrangement = Arrangement.spacedBy(8.dp)) {
                    items(channels) { ch ->
                        FilterChip(
                            selected = selectedChannel == ch,
                            onClick = { selectedChannel = ch },
                            label = { Text(ch) },
                        )
                    }
                }
                CyberTextField(indicator, { indicator = it }, "Paste URL, email headers, WhatsApp/Instagram DM, or SMS", minLines = 3)
                Button(
                    onClick = { vm.analyzeChannelMessage(selectedChannel, indicator) },
                    modifier = Modifier.fillMaxWidth().testTag("inspect_channel_button"),
                ) { Text("Inspect $selectedChannel Message / Link") }
                Row(horizontalArrangement = Arrangement.spacedBy(8.dp), modifier = Modifier.fillMaxWidth()) {
                    OutlinedButton(
                        onClick = {
                            val clip = clipboard.getText()?.text.orEmpty()
                            if (clip.isNotBlank()) indicator = clip
                            vm.scanClipboardText(clip)
                        },
                        modifier = Modifier.weight(1f).testTag("scan_clipboard_button"),
                    ) {
                        Icon(Icons.Rounded.ContentPaste, contentDescription = null, modifier = Modifier.padding(end = 4.dp))
                        Text("Clipboard")
                    }
                    OutlinedButton(
                        onClick = { msgPicker.launch(arrayOf("message/rfc822", "text/*", "*/*")) },
                        modifier = Modifier.weight(1f).testTag("import_eml_button"),
                    ) {
                        Icon(Icons.Rounded.Description, contentDescription = null, modifier = Modifier.padding(end = 4.dp))
                        Text(".eml / .txt")
                    }
                }
                Text(
                    text = "For privacy, Android sandboxes encrypted WhatsApp, Instagram, and Gmail inboxes. Use Share → AI CyberShield, Clipboard, or .eml/.txt export to scan any message.",
                    style = MaterialTheme.typography.labelSmall,
                    color = MaterialTheme.colorScheme.onSurfaceVariant,
                )
            }
        }
        if (state.phishingChecks.isEmpty()) {
            item { EmptyHint(Icons.Rounded.Phishing, "No URL, email, or chat checks yet.") }
        } else {
            items(state.phishingChecks, key = { it.id }) { p ->
                val c = if (p.riskScore >= 60) CyberDanger else if (p.riskScore >= 30) CyberWarning else CyberSuccess
                CyberCard {
                    StatusPill("${p.riskScore}/100 • ${p.inputKind}", c)
                    Text(p.verdict, style = MaterialTheme.typography.titleMedium)
                    Text(p.indicator, style = MaterialTheme.typography.labelMedium, color = CyberSky)
                    Text(p.reasons, style = MaterialTheme.typography.bodyMedium, color = MaterialTheme.colorScheme.onSurfaceVariant)
                }
            }
        }
        item { Spacer(Modifier.height(12.dp)) }
    }
}

@Composable
fun VulnerabilitiesSubScreen(state: DashboardUiState, vm: CyberShieldViewModel) {
    BackHandler { vm.closeSubScreen() }
    var input by remember { mutableStateOf("") }

    LazyColumn(modifier = Modifier.fillMaxSize().padding(horizontal = 16.dp), verticalArrangement = Arrangement.spacedBy(12.dp)) {
        item { SubScreenHeader("Vulnerability Scan", vm::closeSubScreen) }
        item {
            CyberCard {
                Text("Passive review only — CVE banners, configs, or Python code snippets.", style = MaterialTheme.typography.bodyMedium, color = MaterialTheme.colorScheme.onSurfaceVariant)
                CyberTextField(input, { input = it }, "Paste code, config, or Nmap banner", minLines = 4)
                Button(onClick = { vm.scanVulnerabilities(input) }, modifier = Modifier.fillMaxWidth()) { Text("Run Passive Scan") }
            }
        }
        if (state.vulnerabilities.isEmpty()) {
            item { EmptyHint(Icons.Rounded.BugReport, "No findings saved yet.") }
        } else {
            items(state.vulnerabilities, key = { it.id }) { v ->
                CyberCard {
                    Row(horizontalArrangement = Arrangement.spacedBy(8.dp)) {
                        StatusPill(v.severity, severityColor(v.severity))
                        StatusPill(v.cveOrCwe, CyberSky)
                    }
                    Text("${v.target} — ${v.title}", style = MaterialTheme.typography.titleMedium)
                    Text("Fix: ${v.remediation}", style = MaterialTheme.typography.bodyMedium, color = MaterialTheme.colorScheme.primary)
                }
            }
        }
        item { Spacer(Modifier.height(12.dp)) }
    }
}

@Composable
fun PrivacyVaultSubScreen(state: DashboardUiState, vm: CyberShieldViewModel) {
    BackHandler { vm.closeSubScreen() }
    val context = androidx.compose.ui.platform.LocalContext.current
    var appName by remember { mutableStateOf("") }
    var perms by remember { mutableStateOf("") }
    var vKey by remember { mutableStateOf("") }
    var vSecret by remember { mutableStateOf("") }
    var vPass by remember { mutableStateOf("") }
    var selectedFilter by remember { mutableStateOf("All") }
    val filterOptions = listOf("All", "Critical", "Normal", "Sideloaded", "Social/Mail")
    val a11yList = state.liveSnapshot?.enabledAccessibilityServices.orEmpty()
    val sourceItems = if (state.liveSnapshot?.installedAppsAudited?.isNotEmpty() == true) {
        state.liveSnapshot.installedAppsAudited
    } else {
        state.privacyItems
    }
    val criticalCount = remember(sourceItems) { sourceItems.count { it.riskLevel == "CRITICAL" } }
    val normalCount = remember(sourceItems) { sourceItems.count { it.riskLevel != "CRITICAL" } }
    val filteredApps = remember(sourceItems, selectedFilter) {
        when (selectedFilter) {
            "Critical" -> sourceItems.filter { it.riskLevel == "CRITICAL" }
            "Normal" -> sourceItems.filter { it.riskLevel != "CRITICAL" }
            "Sideloaded" -> sourceItems.filter { it.category.contains("Sideloaded", ignoreCase = true) || it.recommendation.contains("Sideloaded", ignoreCase = true) }
            "Social/Mail" -> sourceItems.filter { it.category.contains("Social/Mail", ignoreCase = true) }
            else -> sourceItems
        }
    }

    LazyColumn(modifier = Modifier.fillMaxSize().padding(horizontal = 16.dp), verticalArrangement = Arrangement.spacedBy(12.dp)) {
        item { SubScreenHeader("Apps, Privacy & Vault", vm::closeSubScreen) }
        item {
            CyberCard {
                Row(horizontalArrangement = Arrangement.spacedBy(8.dp), verticalAlignment = Alignment.CenterVertically) {
                    StatusPill("$criticalCount CRITICAL", if (criticalCount > 0) CyberDanger else CyberSuccess)
                    StatusPill("$normalCount NORMAL", CyberSuccess)
                }
                Text("Enabled Accessibility Services (${a11yList.size})", style = MaterialTheme.typography.titleMedium)
                if (a11yList.isEmpty()) {
                    Text("No third-party Accessibility services active on this device.", style = MaterialTheme.typography.bodyMedium, color = CyberSuccess)
                } else {
                    a11yList.forEach { svc ->
                        Text("${svc.label} (${svc.packageName}) — ${svc.capabilities}", style = MaterialTheme.typography.bodyMedium, color = CyberWarning)
                    }
                }
                Text(
                    text = "Apps are marked CRITICAL only when showing malicious or background data-stealing indicators (e.g. SMS/call-log theft combos, Accessibility screen-hijack, stealth background mic/location, dropper overlays, or untrusted sideloads with sensitive access). All other apps are marked NORMAL.",
                    style = MaterialTheme.typography.labelSmall,
                    color = MaterialTheme.colorScheme.onSurfaceVariant,
                )
                Row(horizontalArrangement = Arrangement.spacedBy(8.dp), modifier = Modifier.fillMaxWidth()) {
                    OutlinedButton(onClick = { com.example.security.DeviceAuditor.openAccessibilitySettings(context) }, modifier = Modifier.weight(1f)) {
                        Text("Accessibility Settings")
                    }
                    Button(onClick = { vm.runRealDeviceScan(silent = false) }, modifier = Modifier.weight(1f)) {
                        Text("Rescan Apps")
                    }
                }
            }
        }
        item {
            LazyRow(horizontalArrangement = Arrangement.spacedBy(8.dp)) {
                items(filterOptions) { opt ->
                    FilterChip(
                        selected = selectedFilter == opt,
                        onClick = { selectedFilter = opt },
                        label = { Text(opt) },
                    )
                }
            }
        }
        if (filteredApps.isEmpty()) {
            item { EmptyHint(Icons.Rounded.Lock, "No apps matched '$selectedFilter'.") }
        } else {
            items(filteredApps, key = { "${it.id}_${it.appName}_${it.category}" }) { p ->
                val isCrit = p.riskLevel == "CRITICAL"
                CyberCard(borderColor = (if (isCrit) CyberDanger else CyberSuccess).copy(alpha = 0.45f)) {
                    Row(horizontalArrangement = Arrangement.spacedBy(8.dp), verticalAlignment = Alignment.CenterVertically) {
                        StatusPill(if (isCrit) "CRITICAL" else "NORMAL", if (isCrit) CyberDanger else CyberSuccess)
                        StatusPill(p.category, CyberSky)
                    }
                    Text(p.appName, style = MaterialTheme.typography.titleMedium)
                    Text(p.permissions, style = MaterialTheme.typography.labelSmall, color = MaterialTheme.colorScheme.onSurfaceVariant)
                    Text(
                        p.recommendation,
                        style = MaterialTheme.typography.bodyMedium,
                        color = if (isCrit) CyberDanger else MaterialTheme.colorScheme.primary,
                    )
                }
            }
        }
        item {
            CyberCard {
                Text("Manual Permission Risk Audit", style = MaterialTheme.typography.titleMedium)
                CyberTextField(appName, { appName = it }, "App or service name")
                CyberTextField(perms, { perms = it }, "Permissions (e.g. READ_SMS, CAMERA)")
                Button(onClick = { vm.auditPrivacyApp(appName, "Mobile App", perms) }, modifier = Modifier.fillMaxWidth()) { Text("Audit Permissions") }
            }
        }
        item {
            CyberCard {
                Text("AES-256-GCM Encrypted Vault", style = MaterialTheme.typography.titleMedium)
                CyberTextField(vKey, { vKey = it }, "Entry key")
                CyberTextField(vSecret, { vSecret = it }, "Secret note to encrypt")
                CyberTextField(vPass, { vPass = it }, "Passphrase (6+ chars)", isPassword = true)
                Row(horizontalArrangement = Arrangement.spacedBy(8.dp), modifier = Modifier.fillMaxWidth()) {
                    Button(onClick = { vm.saveVaultEntry(vKey, vSecret, vPass); vSecret = "" }, modifier = Modifier.weight(1f)) { Text("Encrypt") }
                    OutlinedButton(onClick = { vm.readVaultEntry(vKey, vPass) }, modifier = Modifier.weight(1f)) { Text("Decrypt") }
                }
                state.lastVaultPlaintext?.let {
                    Text("Decrypted: $it", style = MaterialTheme.typography.labelMedium, color = CyberSuccess)
                }
                if (state.vaultItems.isNotEmpty()) {
                    Text("Stored keys: ${state.vaultItems.joinToString(", ") { it.itemKey }}", style = MaterialTheme.typography.bodyMedium, color = MaterialTheme.colorScheme.onSurfaceVariant)
                }
            }
        }
        item { Spacer(Modifier.height(12.dp)) }
    }
}

@Composable
fun InvestigatorSubScreen(state: DashboardUiState, vm: CyberShieldViewModel) {
    BackHandler { vm.closeSubScreen() }
    var title by remember { mutableStateOf("") }
    var logs by remember { mutableStateOf("") }
    var watchlist by remember { mutableStateOf("") }

    LazyColumn(modifier = Modifier.fillMaxSize().padding(horizontal = 16.dp), verticalArrangement = Arrangement.spacedBy(12.dp)) {
        item { SubScreenHeader("Attack Investigator", vm::closeSubScreen) }
        item {
            CyberCard {
                Text("Note: An IP address is a network indicator, not proof of personal identity.", style = MaterialTheme.typography.labelMedium, color = CyberWarning)
                CyberTextField(title, { title = it }, "Case title")
                CyberTextField(logs, { logs = it }, "Firewall/server logs", minLines = 4)
                CyberTextField(watchlist, { watchlist = it }, "Watchlist IOCs (comma-separated)")
                Button(onClick = { vm.runInvestigation(title, logs, watchlist) }, modifier = Modifier.fillMaxWidth()) { Text("Extract IOCs & Analyze") }
            }
        }
        if (state.investigations.isEmpty()) {
            item { EmptyHint(Icons.Rounded.ManageSearch, "No incident investigations saved yet.") }
        } else {
            items(state.investigations, key = { it.id }) { inv ->
                CyberCard {
                    Text(inv.title, style = MaterialTheme.typography.titleMedium)
                    Text(inv.iocSummary, style = MaterialTheme.typography.labelMedium, color = CyberSky)
                    Text("Facts: ${inv.facts}", style = MaterialTheme.typography.bodyMedium)
                    Text("Intel: ${inv.intelMatches}", style = MaterialTheme.typography.bodyMedium, color = CyberWarning)
                    Text("Hypotheses: ${inv.hypotheses}", style = MaterialTheme.typography.bodyMedium, color = MaterialTheme.colorScheme.onSurfaceVariant)
                }
            }
        }
        item { Spacer(Modifier.height(12.dp)) }
    }
}

@Composable
fun SettingsSubScreen(state: DashboardUiState, vm: CyberShieldViewModel) {
    BackHandler { vm.closeSubScreen() }
    var oled by remember(state.settings.oledMode) { mutableStateOf(state.settings.oledMode) }
    var audit by remember(state.settings.auditEnabled) { mutableStateOf(state.settings.auditEnabled) }
    var timeout by remember(state.settings.sessionTimeoutMinutes) { mutableStateOf(state.settings.sessionTimeoutMinutes.toString()) }
    var maxAttempts by remember(state.settings.maxFailedAttempts) { mutableStateOf(state.settings.maxFailedAttempts.toString()) }

    LazyColumn(modifier = Modifier.fillMaxSize().padding(horizontal = 16.dp), verticalArrangement = Arrangement.spacedBy(12.dp)) {
        item { SubScreenHeader("Settings", vm::closeSubScreen) }
        item {
            CyberCard {
                Row(verticalAlignment = Alignment.CenterVertically, modifier = Modifier.fillMaxWidth()) {
                    Text("OLED Pure Black Theme", modifier = Modifier.weight(1f))
                    Switch(checked = oled, onCheckedChange = { oled = it })
                }
                Row(verticalAlignment = Alignment.CenterVertically, modifier = Modifier.fillMaxWidth()) {
                    Text("Enable Security Audit Log", modifier = Modifier.weight(1f))
                    Switch(checked = audit, onCheckedChange = { audit = it })
                }
                CyberTextField(timeout, { timeout = it.filter(Char::isDigit) }, "Session timeout (5-1440 min)")
                CyberTextField(maxAttempts, { maxAttempts = it.filter(Char::isDigit) }, "Max failed logins (3-20)")
                Button(
                    onClick = { vm.updateSettings(oled, timeout.toIntOrNull() ?: 30, maxAttempts.toIntOrNull() ?: 5, audit) },
                    modifier = Modifier.fillMaxWidth(),
                ) { Text("Save Settings") }
            }
        }
        item { Spacer(Modifier.height(12.dp)) }
    }
}
