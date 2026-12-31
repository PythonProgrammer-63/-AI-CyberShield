package com.example.ui.screens

import android.Manifest
import android.os.Build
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
import androidx.compose.foundation.lazy.items
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.automirrored.rounded.ArrowBack
import androidx.compose.material.icons.rounded.Block
import androidx.compose.material.icons.rounded.Delete
import androidx.compose.material.icons.rounded.NotificationsActive
import androidx.compose.material.icons.rounded.Security
import androidx.compose.material.icons.rounded.Shield
import androidx.compose.material3.Button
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
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.platform.testTag
import androidx.compose.ui.unit.dp
import com.example.security.SelfDefenseEngine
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
fun SelfDefenseSubScreen(state: DashboardUiState, vm: CyberShieldViewModel) {
    BackHandler { vm.closeSubScreen() }
    val context = LocalContext.current
    var manualIp by remember { mutableStateOf("") }
    var manualReason by remember { mutableStateOf("") }

    val notifPermLauncher = rememberLauncherForActivityResult(
        ActivityResultContracts.RequestPermission(),
    ) { _ ->
        vm.refreshGuardStatus()
    }

    val blockedActiveCount = state.blockedIps.count { it.isBlocked }

    LazyColumn(
        modifier = Modifier.fillMaxSize().padding(horizontal = 16.dp),
        verticalArrangement = Arrangement.spacedBy(12.dp),
    ) {
        item {
            Row(
                verticalAlignment = Alignment.CenterVertically,
                modifier = Modifier.fillMaxWidth().padding(vertical = 4.dp),
            ) {
                IconButton(onClick = vm::closeSubScreen) {
                    Icon(
                        Icons.AutoMirrored.Rounded.ArrowBack,
                        contentDescription = "Back",
                        tint = MaterialTheme.colorScheme.onBackground,
                    )
                }
                Text(
                    "Auto Guard & Self-Defense",
                    style = MaterialTheme.typography.headlineSmall,
                    color = MaterialTheme.colorScheme.onBackground,
                )
            }
        }

        // 1. Real-Time Automatic Background Scanner Card
        item {
            CyberCard(
                borderColor = if (state.notificationAccessGranted && state.postNotificationGranted) {
                    CyberSuccess.copy(alpha = 0.55f)
                } else {
                    CyberWarning.copy(alpha = 0.55f)
                },
            ) {
                Row(horizontalArrangement = Arrangement.spacedBy(6.dp), verticalAlignment = Alignment.CenterVertically) {
                    StatusPill(
                        if (state.notificationAccessGranted) "LIVE GUARD ON" else "ENABLE ACCESS",
                        if (state.notificationAccessGranted) CyberSuccess else CyberWarning,
                    )
                    StatusPill(
                        if (state.postNotificationGranted) "ALERTS ON" else "ALERTS OFF",
                        if (state.postNotificationGranted) CyberSuccess else CyberDanger,
                    )
                }
                Text("Automatic Background Threat Guard", style = MaterialTheme.typography.titleMedium)
                Text(
                    text = "Automatically scans incoming notifications from Gmail, Outlook, WhatsApp, Instagram, Telegram, SMS, browsers, and phone call spam alerts in real time — and immediately pushes a high-priority threat notification.",
                    style = MaterialTheme.typography.bodyMedium,
                    color = MaterialTheme.colorScheme.onSurfaceVariant,
                )
                Row(horizontalArrangement = Arrangement.spacedBy(8.dp), modifier = Modifier.fillMaxWidth()) {
                    Button(
                        onClick = { SelfDefenseEngine.openNotificationAccessSettings(context) },
                        modifier = Modifier.weight(1f).testTag("enable_notification_guard_button"),
                    ) {
                        Icon(Icons.Rounded.Shield, contentDescription = null, modifier = Modifier.padding(end = 4.dp))
                        Text(if (state.notificationAccessGranted) "Guard Access" else "Enable Guard")
                    }
                    OutlinedButton(
                        onClick = {
                            if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.TIRAMISU) {
                                notifPermLauncher.launch(Manifest.permission.POST_NOTIFICATIONS)
                            } else {
                                vm.refreshGuardStatus()
                            }
                        },
                        modifier = Modifier.weight(1f).testTag("enable_post_notifications_button"),
                    ) {
                        Icon(Icons.Rounded.NotificationsActive, contentDescription = null, modifier = Modifier.padding(end = 4.dp))
                        Text("Allow Alerts")
                    }
                }
                Row(verticalAlignment = Alignment.CenterVertically, modifier = Modifier.fillMaxWidth()) {
                    Column(modifier = Modifier.weight(1f)) {
                        Text("Periodic Background Scan (30m)", style = MaterialTheme.typography.titleMedium)
                        Text(
                            if (state.periodicGuardActive) "Scheduled via Android JobScheduler" else "Paused",
                            style = MaterialTheme.typography.labelSmall,
                            color = if (state.periodicGuardActive) CyberSuccess else MaterialTheme.colorScheme.onSurfaceVariant,
                        )
                    }
                    Switch(
                        checked = state.settings.autoBackgroundGuard,
                        onCheckedChange = vm::toggleAutoBackgroundGuard,
                        modifier = Modifier.testTag("toggle_periodic_guard_switch"),
                    )
                }
                Row(verticalAlignment = Alignment.CenterVertically, modifier = Modifier.fillMaxWidth()) {
                    Column(modifier = Modifier.weight(1f)) {
                        Text("Auto-Block Attacker IPs", style = MaterialTheme.typography.titleMedium)
                        Text(
                            "Quarantine source IPs on lockouts, vault tampering, prompt-injection & hooking alerts",
                            style = MaterialTheme.typography.labelSmall,
                            color = MaterialTheme.colorScheme.onSurfaceVariant,
                        )
                    }
                    Switch(
                        checked = state.settings.autoBlockAttackers,
                        onCheckedChange = vm::toggleAutoBlockAttackers,
                        modifier = Modifier.testTag("toggle_autoblock_switch"),
                    )
                }
                Text(
                    text = "Android sandbox note: Live scanning inspects incoming notification alerts, Share Sheet items, clipboard links, and scheduled app/OS checks. Normal apps cannot silently read live Chrome tab contents, inside encrypted apps without notifications, or phone call audio.",
                    style = MaterialTheme.typography.labelSmall,
                    color = MaterialTheme.colorScheme.onSurfaceVariant,
                )
            }
        }

        // 2. App Self-Defense Flaw Audit
        item {
            CyberCard {
                Row(verticalAlignment = Alignment.CenterVertically, horizontalArrangement = Arrangement.spacedBy(8.dp)) {
                    Icon(Icons.Rounded.Security, contentDescription = null, tint = MaterialTheme.colorScheme.primary)
                    Text("App Self-Defense Flaw Audit", style = MaterialTheme.typography.titleMedium, modifier = Modifier.weight(1f))
                }
                if (state.selfDefenseChecks.isEmpty()) {
                    Text("Tap below to run live self-hardening checks on AI CyberShield.", style = MaterialTheme.typography.bodyMedium, color = MaterialTheme.colorScheme.onSurfaceVariant)
                } else {
                    state.selfDefenseChecks.forEach { chk ->
                        Row(
                            verticalAlignment = Alignment.CenterVertically,
                            horizontalArrangement = Arrangement.spacedBy(8.dp),
                            modifier = Modifier.fillMaxWidth(),
                        ) {
                            StatusPill(chk.status, severityColor(chk.status))
                            Column(modifier = Modifier.weight(1f)) {
                                Text(chk.title, style = MaterialTheme.typography.titleMedium)
                                Text(chk.detail, style = MaterialTheme.typography.bodyMedium, color = MaterialTheme.colorScheme.onSurfaceVariant)
                            }
                        }
                    }
                }
                OutlinedButton(
                    onClick = { vm.runSelfDefenseAudit() },
                    modifier = Modifier.fillMaxWidth().testTag("run_self_defense_button"),
                ) {
                    Text("Re-Check App Flaws & Hooking")
                }
            }
        }

        // 3. Attacker IP Blocklist & Capture
        item {
            CyberCard {
                Row(horizontalArrangement = Arrangement.spacedBy(8.dp), verticalAlignment = Alignment.CenterVertically) {
                    StatusPill("$blockedActiveCount BLOCKED", if (blockedActiveCount > 0) CyberDanger else CyberSuccess)
                    Text("Attacker IP Blocklist", style = MaterialTheme.typography.titleMedium)
                }
                Text(
                    text = "Captures and blocks attacker IP indicators from repeated login lockouts, tampered vault attempts, prompt-injection attacks, Frida hooking probes, critical threat alerts, or manual entry.",
                    style = MaterialTheme.typography.bodyMedium,
                    color = MaterialTheme.colorScheme.onSurfaceVariant,
                )
                CyberTextField(manualIp, { manualIp = it }, "IPv4 address to block (e.g. 203.0.113.10)")
                CyberTextField(manualReason, { manualReason = it }, "Reason (optional)")
                Button(
                    onClick = {
                        vm.blockIpManually(manualIp, manualReason)
                        manualIp = ""
                        manualReason = ""
                    },
                    modifier = Modifier.fillMaxWidth().testTag("block_ip_button"),
                ) {
                    Icon(Icons.Rounded.Block, contentDescription = null, modifier = Modifier.padding(end = 6.dp))
                    Text("Block IP Indicator")
                }
                Text(
                    text = "Note: Blocklist enforces quarantine inside AI CyberShield. Android prevents non-root apps from blocking external ISP-level traffic system-wide without a VPN firewall profile.",
                    style = MaterialTheme.typography.labelSmall,
                    color = MaterialTheme.colorScheme.onSurfaceVariant,
                )
            }
        }

        if (state.blockedIps.isEmpty()) {
            item { EmptyHint(Icons.Rounded.Block, "No attacker IPs captured or blocked yet.") }
        } else {
            items(state.blockedIps, key = { it.id }) { item ->
                CyberCard(borderColor = (if (item.isBlocked) CyberDanger else CyberSky).copy(alpha = 0.5f)) {
                    Row(horizontalArrangement = Arrangement.spacedBy(8.dp), verticalAlignment = Alignment.CenterVertically) {
                        StatusPill(if (item.isBlocked) "BLOCKED" else "UNBLOCKED", if (item.isBlocked) CyberDanger else CyberSky)
                        StatusPill("${item.attempts}x • ${item.source}", CyberWarning)
                    }
                    Text(item.ipAddress, style = MaterialTheme.typography.titleLarge)
                    Text(item.reason, style = MaterialTheme.typography.bodyMedium, color = MaterialTheme.colorScheme.onSurfaceVariant)
                    Row(horizontalArrangement = Arrangement.spacedBy(8.dp), modifier = Modifier.fillMaxWidth()) {
                        OutlinedButton(
                            onClick = { vm.toggleIpBlocked(item.id, !item.isBlocked) },
                            modifier = Modifier.weight(1f),
                        ) {
                            Text(if (item.isBlocked) "Unblock" else "Re-Block")
                        }
                        IconButton(onClick = { vm.removeBlockedIp(item.id) }) {
                            Icon(Icons.Rounded.Delete, contentDescription = "Remove IP entry", tint = CyberDanger)
                        }
                    }
                }
            }
        }
        item { Spacer(Modifier.height(12.dp)) }
    }
}
