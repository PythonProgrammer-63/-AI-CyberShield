package com.example.ui.screens

import androidx.activity.compose.BackHandler
import androidx.activity.compose.rememberLauncherForActivityResult
import androidx.activity.result.contract.ActivityResultContracts
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.ExperimentalLayoutApi
import androidx.compose.foundation.layout.FlowRow
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.Spacer
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.height
import androidx.compose.foundation.layout.heightIn
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.width
import androidx.compose.foundation.lazy.LazyColumn
import androidx.compose.foundation.lazy.items
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.verticalScroll
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.automirrored.rounded.ArrowBack
import androidx.compose.material.icons.rounded.Android
import androidx.compose.material.icons.rounded.Block
import androidx.compose.material.icons.rounded.Delete
import androidx.compose.material.icons.rounded.Description
import androidx.compose.material.icons.rounded.Refresh
import androidx.compose.material.icons.rounded.Share
import androidx.compose.material.icons.rounded.Shield
import androidx.compose.material.icons.rounded.Visibility
import androidx.compose.material3.AlertDialog
import androidx.compose.material3.Button
import androidx.compose.material3.ButtonDefaults
import androidx.compose.material3.CircularProgressIndicator
import androidx.compose.material3.Icon
import androidx.compose.material3.IconButton
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.OutlinedButton
import androidx.compose.material3.Text
import androidx.compose.material3.TextButton
import androidx.compose.runtime.Composable
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.platform.testTag
import androidx.compose.ui.unit.dp
import com.example.security.DeviceAuditor
import com.example.ui.components.CyberCard
import com.example.ui.components.EmptyHint
import com.example.ui.components.PostureRing
import com.example.ui.components.StatusPill
import com.example.ui.components.severityColor
import com.example.ui.theme.CyberDanger
import com.example.ui.theme.CyberSky
import com.example.ui.theme.CyberSuccess
import com.example.ui.theme.CyberWarning
import com.example.viewmodel.CyberShieldViewModel
import com.example.viewmodel.DashboardUiState
import com.example.viewmodel.PendingApkDecision
import com.example.viewmodel.ShieldTab
import com.example.viewmodel.SubScreen

@Composable
private fun AdvHeader(title: String, onBack: () -> Unit) {
    Row(verticalAlignment = Alignment.CenterVertically, modifier = Modifier.fillMaxWidth().padding(vertical = 4.dp)) {
        IconButton(onClick = onBack) {
            Icon(Icons.AutoMirrored.Rounded.ArrowBack, contentDescription = "Back", tint = MaterialTheme.colorScheme.onBackground)
        }
        Text(title, style = MaterialTheme.typography.headlineSmall, color = MaterialTheme.colorScheme.onBackground)
    }
}

@OptIn(ExperimentalLayoutApi::class)
@Composable
private fun ApkInstallDecisionDialog(
    decision: PendingApkDecision,
    onInstall: () -> Unit,
    onBlock: () -> Unit,
    onShareReport: () -> Unit,
    onDismiss: () -> Unit,
) {
    val scan = decision.report.entity
    val isBlocked = decision.alreadyBlocked != null
    val isHighRisk = scan.riskScore >= 65 || isBlocked
    val accent = when {
        isHighRisk -> CyberDanger
        scan.riskScore >= 30 -> CyberWarning
        else -> CyberSuccess
    }

    AlertDialog(
        onDismissRequest = onDismiss,
        containerColor = MaterialTheme.colorScheme.surface,
        title = {
            Column(verticalArrangement = Arrangement.spacedBy(6.dp)) {
                Row(horizontalArrangement = Arrangement.spacedBy(6.dp), verticalAlignment = Alignment.CenterVertically) {
                    StatusPill(
                        if (isBlocked) "BLOCKED BY POLICY" else "RISK ${scan.riskScore}/100",
                        accent,
                    )
                    StatusPill("API ${scan.targetSdk}", CyberSky)
                }
                Text(scan.fileName, style = MaterialTheme.typography.titleLarge)
            }
        },
        text = {
            Column(
                modifier = Modifier.heightIn(max = 380.dp).verticalScroll(rememberScrollState()),
                verticalArrangement = Arrangement.spacedBy(10.dp),
            ) {
                Text(scan.verdict, style = MaterialTheme.typography.titleMedium, color = accent)
                if (isBlocked) {
                    Text(
                        "Previously blocked: ${decision.alreadyBlocked?.reason}",
                        style = MaterialTheme.typography.bodyMedium,
                        color = CyberDanger,
                    )
                }
                Text(
                    "Package: ${scan.packageName}\nVersion: ${scan.versionName} • Debuggable: ${if (scan.isDebuggable) "YES" else "No"}\nDEX: ${scan.dexCount} • Native .so: ${scan.nativeLibsCount}\nSHA-256: ${scan.sha256.take(28)}…",
                    style = MaterialTheme.typography.labelSmall,
                    color = CyberSky,
                )
                Text("Critical Permissions (${decision.report.criticalPermissions.size}/${decision.report.allPermissionsCount})", style = MaterialTheme.typography.titleMedium)
                if (decision.report.criticalPermissions.isEmpty()) {
                    Text("No critical/sensitive permissions requested.", style = MaterialTheme.typography.bodyMedium, color = CyberSuccess)
                } else {
                    FlowRow(
                        horizontalArrangement = Arrangement.spacedBy(6.dp),
                        verticalArrangement = Arrangement.spacedBy(6.dp),
                    ) {
                        decision.report.criticalPermissions.forEach { perm ->
                            StatusPill(perm, CyberDanger)
                        }
                    }
                }
                Text("Security Findings", style = MaterialTheme.typography.titleMedium)
                Text(scan.findings, style = MaterialTheme.typography.bodyMedium, color = MaterialTheme.colorScheme.onSurfaceVariant)
                if (!decision.report.isValidPackage) {
                    Text(
                        "Cannot install: ${decision.report.parseError ?: "This file is not a valid signed Android APK package."}",
                        style = MaterialTheme.typography.bodyMedium,
                        color = CyberDanger,
                    )
                }
                Text(
                    "If you choose 'Do Not Install & Block', AI CyberShield immediately deletes the staged APK copy and permanently blocks this package & SHA-256 locally. Android apps cannot remotely disable or block an app on its external server — use 'Report APK' to share threat evidence.",
                    style = MaterialTheme.typography.labelSmall,
                    color = MaterialTheme.colorScheme.onSurfaceVariant,
                )
                OutlinedButton(
                    onClick = onShareReport,
                    modifier = Modifier.fillMaxWidth().testTag("apk_share_report_button"),
                ) {
                    Icon(Icons.Rounded.Share, contentDescription = null, modifier = Modifier.padding(end = 6.dp))
                    Text("Report / Share APK Evidence")
                }
            }
        },
        confirmButton = {
            Column(modifier = Modifier.fillMaxWidth(), verticalArrangement = Arrangement.spacedBy(8.dp)) {
                Button(
                    onClick = onBlock,
                    colors = ButtonDefaults.buttonColors(containerColor = CyberDanger),
                    modifier = Modifier.fillMaxWidth().testTag("apk_decline_block_button"),
                ) {
                    Icon(Icons.Rounded.Block, contentDescription = null, modifier = Modifier.padding(end = 6.dp))
                    Text("Do Not Install & Block")
                }
                OutlinedButton(
                    onClick = onInstall,
                    enabled = decision.report.isValidPackage,
                    modifier = Modifier.fillMaxWidth().testTag("apk_approve_install_button"),
                ) {
                    Icon(Icons.Rounded.Android, contentDescription = null, modifier = Modifier.padding(end = 6.dp))
                    Text(
                        when {
                            !decision.report.isValidPackage -> "Invalid APK (Cannot Install)"
                            isHighRisk -> "Install Anyway (Package Manager)"
                            else -> "Install (Package Manager)"
                        },
                    )
                }
                TextButton(
                    onClick = onDismiss,
                    modifier = Modifier.align(Alignment.End),
                ) {
                    Text("Cancel")
                }
            }
        },
    )
}

@Composable
fun ApkAndLogsSubScreen(state: DashboardUiState, vm: CyberShieldViewModel) {
    BackHandler { vm.closeSubScreen() }
    val context = LocalContext.current

    val apkPicker = rememberLauncherForActivityResult(ActivityResultContracts.OpenDocument()) { uri ->
        if (uri != null) vm.scanApkUri(uri)
    }
    val apkFolderPicker = rememberLauncherForActivityResult(ActivityResultContracts.OpenDocumentTree()) { uri ->
        if (uri != null) vm.scanDeviceApkFolder(uri)
    }
    val logPicker = rememberLauncherForActivityResult(ActivityResultContracts.OpenDocument()) { uri ->
        if (uri != null) vm.scanLogFileUri(uri)
    }

    state.pendingApkDecision?.let { decision ->
        ApkInstallDecisionDialog(
            decision = decision,
            onInstall = { vm.approveAndInstallApk(context) },
            onBlock = { vm.declineAndBlockApk() },
            onShareReport = { vm.shareApkThreatReport(context, decision) },
            onDismiss = { vm.dismissApkDecision() },
        )
    }

    LazyColumn(
        modifier = Modifier.fillMaxSize().padding(horizontal = 16.dp),
        verticalArrangement = Arrangement.spacedBy(12.dp),
    ) {
        item { AdvHeader("Pre-Install APK & Log Scanner", vm::closeSubScreen) }

        item {
            CyberCard(borderColor = MaterialTheme.colorScheme.primary.copy(alpha = 0.55f)) {
                Row(verticalAlignment = Alignment.CenterVertically, horizontalArrangement = Arrangement.spacedBy(8.dp)) {
                    StatusPill("PRE-INSTALL GATE", MaterialTheme.colorScheme.primary)
                    StatusPill("DEVICE APK SCAN", CyberSky)
                }
                Text("Scan APK Files on Device", style = MaterialTheme.typography.titleMedium)
                Text(
                    text = "Scan a single .apk file or select a device folder (like Downloads) to check every APK stored there for risk, SHA-256 hash, and critical permissions — then choose Install or Do Not Install & Block.",
                    style = MaterialTheme.typography.bodyMedium,
                    color = MaterialTheme.colorScheme.onSurfaceVariant,
                )
                Row(horizontalArrangement = Arrangement.spacedBy(8.dp), modifier = Modifier.fillMaxWidth()) {
                    Button(
                        onClick = { apkPicker.launch(arrayOf("application/vnd.android.package-archive", "*/*")) },
                        enabled = !state.isScanning,
                        modifier = Modifier.weight(1f).testTag("pick_apk_button"),
                    ) {
                        if (state.isScanning) {
                            CircularProgressIndicator(
                                color = MaterialTheme.colorScheme.onPrimary,
                                modifier = Modifier.height(18.dp).width(18.dp),
                            )
                        } else {
                            Icon(Icons.Rounded.Android, contentDescription = null, modifier = Modifier.padding(end = 4.dp))
                            Text("Pick APK")
                        }
                    }
                    OutlinedButton(
                        onClick = { apkFolderPicker.launch(null) },
                        enabled = !state.isScanning,
                        modifier = Modifier.weight(1f).testTag("scan_apk_folder_button"),
                    ) {
                        Text("Scan Folder")
                    }
                }
                Text(
                    text = "Zero-permission Storage Access Framework keeps your files private while letting you scan every APK in Downloads or any chosen folder.",
                    style = MaterialTheme.typography.labelSmall,
                    color = MaterialTheme.colorScheme.onSurfaceVariant,
                )
            }
        }

        if (state.deviceApkResults.isNotEmpty()) {
            item {
                Text("APKs Found on Device (${state.deviceApkResults.size})", style = MaterialTheme.typography.titleMedium, color = MaterialTheme.colorScheme.onBackground)
            }
            items(state.deviceApkResults, key = { "dev_${it.report.entity.sha256}_${it.report.entity.fileName}" }) { item ->
                val sc = item.report.entity
                val isBlocked = item.alreadyBlocked != null
                val c = if (isBlocked || sc.riskScore >= 65) CyberDanger else if (sc.riskScore >= 30) CyberWarning else CyberSuccess
                CyberCard(borderColor = c.copy(alpha = 0.55f)) {
                    Row(horizontalArrangement = Arrangement.spacedBy(6.dp), verticalAlignment = Alignment.CenterVertically) {
                        StatusPill(if (isBlocked) "BLOCKED" else if (sc.riskScore >= 65) "CRITICAL" else if (sc.riskScore >= 30) "SUSPICIOUS" else "NORMAL", c)
                        StatusPill("${sc.riskScore}/100", CyberSky)
                    }
                    Text(sc.fileName, style = MaterialTheme.typography.titleMedium)
                    Text("${sc.packageName} • v${sc.versionName} • ${item.report.criticalPermissions.size} critical perms", style = MaterialTheme.typography.labelSmall, color = CyberSky)
                    OutlinedButton(
                        onClick = { vm.reviewDeviceApk(item) },
                        modifier = Modifier.fillMaxWidth(),
                    ) {
                        Text("Review / Install / Block")
                    }
                }
            }
        }

        if (state.blockedApks.isNotEmpty()) {
            item {
                Text("Blocked APK Quarantine (${state.blockedApks.size})", style = MaterialTheme.typography.titleMedium, color = CyberDanger)
            }
            items(state.blockedApks, key = { "blk_${it.id}" }) { blk ->
                CyberCard(borderColor = CyberDanger.copy(alpha = 0.55f)) {
                    Row(horizontalArrangement = Arrangement.spacedBy(6.dp), verticalAlignment = Alignment.CenterVertically) {
                        StatusPill("BLOCKED", CyberDanger)
                        StatusPill("RISK ${blk.riskScore}/100", CyberWarning)
                    }
                    Text(blk.fileName, style = MaterialTheme.typography.titleMedium)
                    Text("${blk.packageName} • SHA-256: ${blk.sha256.take(24)}…", style = MaterialTheme.typography.labelSmall, color = CyberSky)
                    Text(blk.reason, style = MaterialTheme.typography.bodyMedium, color = MaterialTheme.colorScheme.onSurfaceVariant)
                    Row(horizontalArrangement = Arrangement.End, modifier = Modifier.fillMaxWidth()) {
                        IconButton(onClick = { vm.unblockApk(blk.id) }) {
                            Icon(Icons.Rounded.Delete, contentDescription = "Unblock APK", tint = CyberDanger)
                        }
                    }
                }
            }
        }

        item {
            CyberCard {
                Row(verticalAlignment = Alignment.CenterVertically, horizontalArrangement = Arrangement.spacedBy(8.dp)) {
                    StatusPill("MALICIOUS LOGS", CyberWarning)
                }
                Text("Import & Scan Log Files", style = MaterialTheme.typography.titleMedium)
                Text(
                    text = "Android restricts silent reading of other apps' private logcat streams. Export a logcat, firewall, or crash log file and scan it here for dynamic DEX loading, Accessibility abuse, root traces, and C2 beacons.",
                    style = MaterialTheme.typography.bodyMedium,
                    color = MaterialTheme.colorScheme.onSurfaceVariant,
                )
                Row(horizontalArrangement = Arrangement.spacedBy(8.dp), modifier = Modifier.fillMaxWidth()) {
                    Button(
                        onClick = { logPicker.launch(arrayOf("text/*", "*/*")) },
                        modifier = Modifier.weight(1f).testTag("pick_log_file_button"),
                    ) {
                        Icon(Icons.Rounded.Description, contentDescription = null, modifier = Modifier.padding(end = 6.dp))
                        Text("Import Log File")
                    }
                    OutlinedButton(
                        onClick = { vm.refreshExitLogs() },
                        modifier = Modifier.weight(1f).testTag("refresh_exit_logs_button"),
                    ) {
                        Icon(Icons.Rounded.Refresh, contentDescription = null, modifier = Modifier.padding(end = 4.dp))
                        Text("Refresh OS")
                    }
                }
            }
        }

        item {
            CyberCard {
                Text("OS Historical Process Exit Logs (${state.exitLogs.size})", style = MaterialTheme.typography.titleMedium)
                if (state.exitLogs.isEmpty()) {
                    Text("Tap 'Refresh OS' to query Android historical crash/exit reasons.", style = MaterialTheme.typography.bodyMedium, color = MaterialTheme.colorScheme.onSurfaceVariant)
                } else {
                    state.exitLogs.take(8).forEach { line ->
                        Text(line, style = MaterialTheme.typography.labelSmall, color = CyberSky)
                    }
                }
            }
        }

        item {
            Text("APK Scan History (${state.apkScans.size})", style = MaterialTheme.typography.titleMedium, color = MaterialTheme.colorScheme.onBackground)
        }
        if (state.apkScans.isEmpty()) {
            item { EmptyHint(Icons.Rounded.Android, "No APK files scanned yet. Pick a .apk above to inspect.") }
        } else {
            items(state.apkScans, key = { it.id }) { scan ->
                val c = if (scan.riskScore >= 65) CyberDanger else if (scan.riskScore >= 30) CyberWarning else CyberSuccess
                CyberCard(borderColor = c.copy(alpha = 0.5f)) {
                    Row(horizontalArrangement = Arrangement.spacedBy(6.dp), verticalAlignment = Alignment.CenterVertically) {
                        StatusPill("${scan.riskScore}/100", c)
                        StatusPill("API ${scan.targetSdk}", CyberSky)
                        if (scan.isDebuggable) StatusPill("DEBUGGABLE", CyberDanger)
                    }
                    Text(scan.fileName, style = MaterialTheme.typography.titleMedium)
                    Text("${scan.packageName} • v${scan.versionName} • ${scan.dexCount} DEX / ${scan.nativeLibsCount} .so", style = MaterialTheme.typography.labelSmall, color = CyberSky)
                    Text("SHA-256: ${scan.sha256.take(28)}…", style = MaterialTheme.typography.labelSmall, color = MaterialTheme.colorScheme.onSurfaceVariant)
                    Text(scan.verdict, style = MaterialTheme.typography.labelMedium, color = c)
                    Text(scan.findings, style = MaterialTheme.typography.bodyMedium, color = MaterialTheme.colorScheme.onSurfaceVariant)
                }
            }
        }
        item { Spacer(Modifier.height(12.dp)) }
    }
}

@Composable
fun AttackerPerspectiveSubScreen(state: DashboardUiState, vm: CyberShieldViewModel) {
    BackHandler { vm.closeSubScreen() }
    val context = LocalContext.current
    val exposure = state.attackSurfaceScore
    val defenseScore = (100 - exposure).coerceIn(0, 100)

    LazyColumn(
        modifier = Modifier.fillMaxSize().padding(horizontal = 16.dp),
        verticalArrangement = Arrangement.spacedBy(12.dp),
    ) {
        item { AdvHeader("Attacker Perspective", vm::closeSubScreen) }

        item {
            CyberCard(borderColor = severityColor(if (exposure >= 60) "CRITICAL" else if (exposure >= 30) "WARN" else "PASS").copy(alpha = 0.55f)) {
                Row(verticalAlignment = Alignment.CenterVertically, modifier = Modifier.fillMaxWidth()) {
                    PostureRing(score = defenseScore)
                    Spacer(Modifier.width(16.dp))
                    Column(modifier = Modifier.weight(1f), verticalArrangement = Arrangement.spacedBy(6.dp)) {
                        StatusPill(
                            "EXPOSURE $exposure/100",
                            if (exposure >= 60) CyberDanger else if (exposure >= 30) CyberWarning else CyberSuccess,
                        )
                        Text("How an Attacker Sees This Device", style = MaterialTheme.typography.titleLarge)
                        Text(
                            text = "Defensive kill-chain analysis computed live from your real OS settings, visible apps, APK scans, open ports, and saved log findings.",
                            style = MaterialTheme.typography.bodyMedium,
                            color = MaterialTheme.colorScheme.onSurfaceVariant,
                        )
                    }
                }
                OutlinedButton(
                    onClick = { vm.runRealDeviceScan(silent = false) },
                    modifier = Modifier.fillMaxWidth().testTag("refresh_attacker_view_button"),
                ) {
                    Text("Re-Evaluate Attack Surface")
                }
            }
        }

        if (state.attackerVectors.isEmpty()) {
            item { EmptyHint(Icons.Rounded.Visibility, "Run a device scan to build the kill-chain exposure map.") }
        } else {
            items(state.attackerVectors, key = { "${it.tactic}_${it.title}" }) { vec ->
                val pillColor = if (vec.severity == "DEFENDED") CyberSuccess else severityColor(vec.severity)
                CyberCard(borderColor = pillColor.copy(alpha = 0.45f)) {
                    Row(horizontalArrangement = Arrangement.spacedBy(8.dp), verticalAlignment = Alignment.CenterVertically) {
                        StatusPill(vec.tactic, CyberSky)
                        StatusPill(vec.severity, pillColor)
                    }
                    Text(vec.title, style = MaterialTheme.typography.titleMedium)
                    Text("Observed: ${vec.evidence}", style = MaterialTheme.typography.bodyMedium, color = MaterialTheme.colorScheme.onSurfaceVariant)
                    Text("Defense: ${vec.countermeasure}", style = MaterialTheme.typography.bodyMedium, color = MaterialTheme.colorScheme.primary)
                    OutlinedButton(
                        onClick = {
                            when (vec.targetScreen) {
                                "APK_LOGS" -> vm.openSubScreen(SubScreen.APK_LOGS)
                                "PRIVACY" -> vm.openSubScreen(SubScreen.PRIVACY)
                                "PHISHING" -> vm.openSubScreen(SubScreen.PHISHING)
                                "VULNERABILITIES" -> vm.openSubScreen(SubScreen.VULNERABILITIES)
                                "NETWORK" -> vm.selectTab(ShieldTab.NETWORK)
                                "SCAN" -> vm.selectTab(ShieldTab.SCAN)
                                "A11Y_SETTINGS" -> DeviceAuditor.openAccessibilitySettings(context)
                                "SECURITY_SETTINGS" -> DeviceAuditor.openSecuritySettings(context)
                            }
                        },
                        modifier = Modifier.fillMaxWidth(),
                    ) {
                        Icon(Icons.Rounded.Shield, contentDescription = null, modifier = Modifier.padding(end = 6.dp))
                        Text(vec.actionLabel)
                    }
                }
            }
        }
        item { Spacer(Modifier.height(12.dp)) }
    }
}
