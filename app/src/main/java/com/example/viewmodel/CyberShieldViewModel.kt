package com.example.viewmodel

import android.app.Application
import android.content.Context
import android.content.Intent
import android.net.Uri
import androidx.lifecycle.AndroidViewModel
import androidx.lifecycle.viewModelScope
import com.example.data.ApkScanEntity
import com.example.data.AppSettingsEntity
import com.example.data.AssistantMessageEntity
import com.example.data.AuditLogEntity
import com.example.data.BlockedApkEntity
import com.example.data.BlockedIpEntity
import com.example.data.CyberShieldDatabase
import com.example.data.InvestigationEntity
import com.example.data.NetworkHostEntity
import com.example.data.PhishingEntity
import com.example.data.PrivacyEntity
import com.example.data.SecurityAlertEntity
import com.example.data.ThreatEntity
import com.example.data.UserEntity
import com.example.data.VaultEntity
import com.example.data.VulnerabilityEntity
import com.example.security.ApkScanReport
import com.example.security.ApkScanner
import com.example.security.AppThreatAnalyzer
import com.example.security.AttackVector
import com.example.security.CryptoEngine
import com.example.security.DeviceAuditor
import com.example.security.DeviceCheck
import com.example.security.InstallLaunchResult
import com.example.security.LiveDeviceSnapshot
import com.example.security.SecurityEngines
import com.example.security.SelfDefenseEngine
import com.example.security.ThreatAlertNotifier
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.flow.SharingStarted
import kotlinx.coroutines.flow.StateFlow
import kotlinx.coroutines.flow.asStateFlow
import kotlinx.coroutines.flow.combine
import kotlinx.coroutines.flow.stateIn
import kotlinx.coroutines.launch
import android.provider.OpenableColumns

enum class ShieldTab(val label: String) {
    DASHBOARD("Home"),
    SCAN("Shield"),
    NETWORK("Network"),
    ASSISTANT("AI"),
    MORE("Ops"),
}

enum class SubScreen {
    NONE,
    AUTH,
    PHISHING,
    VULNERABILITIES,
    PRIVACY,
    INVESTIGATOR,
    APK_LOGS,
    ATTACKER,
    SELF_DEFENSE,
    SETTINGS,
}

data class PendingApkDecision(
    val report: ApkScanReport,
    val alreadyBlocked: BlockedApkEntity?,
)

data class DashboardUiState(
    val activeUser: UserEntity? = null,
    val statusBanner: String? = null,
    val isBannerError: Boolean = false,
    val lastVaultPlaintext: String? = null,
    val isScanning: Boolean = false,
    val liveSnapshot: LiveDeviceSnapshot? = null,
    val localInterfaces: List<String> = emptyList(),
    val exitLogs: List<String> = emptyList(),
    val attackerVectors: List<AttackVector> = emptyList(),
    val attackSurfaceScore: Int = 0,
    val selfDefenseChecks: List<DeviceCheck> = emptyList(),
    val notificationAccessGranted: Boolean = false,
    val postNotificationGranted: Boolean = false,
    val periodicGuardActive: Boolean = false,
    val pendingApkDecision: PendingApkDecision? = null,
    val deviceApkResults: List<PendingApkDecision> = emptyList(),
    val auditLogs: List<AuditLogEntity> = emptyList(),
    val threats: List<ThreatEntity> = emptyList(),
    val hosts: List<NetworkHostEntity> = emptyList(),
    val vulnerabilities: List<VulnerabilityEntity> = emptyList(),
    val phishingChecks: List<PhishingEntity> = emptyList(),
    val privacyItems: List<PrivacyEntity> = emptyList(),
    val vaultItems: List<VaultEntity> = emptyList(),
    val investigations: List<InvestigationEntity> = emptyList(),
    val assistantMessages: List<AssistantMessageEntity> = emptyList(),
    val alerts: List<SecurityAlertEntity> = emptyList(),
    val apkScans: List<ApkScanEntity> = emptyList(),
    val blockedIps: List<BlockedIpEntity> = emptyList(),
    val blockedApks: List<BlockedApkEntity> = emptyList(),
    val settings: AppSettingsEntity = AppSettingsEntity(),
)

class CyberShieldViewModel(application: Application) : AndroidViewModel(application) {
    private val dao = CyberShieldDatabase.getInstance(application).dao()

    private val _activeUser = MutableStateFlow<UserEntity?>(null)
    private val _statusBanner = MutableStateFlow<Pair<String, Boolean>?>(null)
    private val _lastVaultPlaintext = MutableStateFlow<String?>(null)
    private val _isScanning = MutableStateFlow(false)
    private val _liveSnapshot = MutableStateFlow<LiveDeviceSnapshot?>(null)
    private val _localInterfaces = MutableStateFlow(SecurityEngines.localDeviceInterfaces())
    private val _exitLogs = MutableStateFlow<List<String>>(emptyList())
    private val _selfDefenseChecks = MutableStateFlow<List<DeviceCheck>>(emptyList())
    private val _guardFlags = MutableStateFlow(Triple(false, false, false)) // notifListener, postNotif, jobScheduled
    private val _pendingApkDecision = MutableStateFlow<PendingApkDecision?>(null)
    private val _deviceApkResults = MutableStateFlow<List<PendingApkDecision>>(emptyList())

    private val _selectedTab = MutableStateFlow(ShieldTab.DASHBOARD)
    val selectedTab: StateFlow<ShieldTab> = _selectedTab.asStateFlow()

    private val _subScreen = MutableStateFlow(SubScreen.NONE)
    val subScreen: StateFlow<SubScreen> = _subScreen.asStateFlow()

    val uiState: StateFlow<DashboardUiState> = combine(
        listOf(
            _activeUser,
            _statusBanner,
            _lastVaultPlaintext,
            _isScanning,
            _liveSnapshot,
            _localInterfaces,
            _exitLogs,
            _selfDefenseChecks,
            _guardFlags,
            _pendingApkDecision,
            _deviceApkResults,
            dao.observeAuditLogs(),
            dao.observeThreats(),
            dao.observeHosts(),
            dao.observeVulnerabilities(),
            dao.observePhishing(),
            dao.observePrivacy(),
            dao.observeVaultItems(),
            dao.observeInvestigations(),
            dao.observeAssistantMessages(),
            dao.observeAlerts(),
            dao.observeApkScans(),
            dao.observeBlockedIps(),
            dao.observeBlockedApks(),
            dao.observeSettings(),
        ),
    ) { arr ->
        val banner = arr[1] as Pair<*, *>?
        @Suppress("UNCHECKED_CAST")
        val snap = arr[4] as LiveDeviceSnapshot?
        @Suppress("UNCHECKED_CAST")
        val guard = arr[8] as Triple<Boolean, Boolean, Boolean>
        @Suppress("UNCHECKED_CAST")
        val threats = arr[12] as List<ThreatEntity>
        @Suppress("UNCHECKED_CAST")
        val hosts = arr[13] as List<NetworkHostEntity>
        @Suppress("UNCHECKED_CAST")
        val vulns = arr[14] as List<VulnerabilityEntity>
        @Suppress("UNCHECKED_CAST")
        val privacy = arr[16] as List<PrivacyEntity>
        @Suppress("UNCHECKED_CAST")
        val apkScans = arr[21] as List<ApkScanEntity>
        @Suppress("UNCHECKED_CAST")
        val blockedIps = arr[22] as List<BlockedIpEntity>
        @Suppress("UNCHECKED_CAST")
        val blockedApks = arr[23] as List<BlockedApkEntity>
        val vectors = AppThreatAnalyzer.buildAttackerPerspective(
            snapshot = snap,
            hosts = hosts,
            vulns = vulns,
            threats = threats,
            apkScans = apkScans,
            privacyItems = if (snap?.installedAppsAudited?.isNotEmpty() == true) snap.installedAppsAudited else privacy,
        )
        @Suppress("UNCHECKED_CAST")
        DashboardUiState(
            activeUser = arr[0] as UserEntity?,
            statusBanner = banner?.first as String?,
            isBannerError = (banner?.second as Boolean?) ?: false,
            lastVaultPlaintext = arr[2] as String?,
            isScanning = arr[3] as Boolean,
            liveSnapshot = snap,
            localInterfaces = arr[5] as List<String>,
            exitLogs = arr[6] as List<String>,
            selfDefenseChecks = arr[7] as List<DeviceCheck>,
            notificationAccessGranted = guard.first,
            postNotificationGranted = guard.second,
            periodicGuardActive = guard.third,
            pendingApkDecision = arr[9] as PendingApkDecision?,
            deviceApkResults = arr[10] as List<PendingApkDecision>,
            attackerVectors = vectors,
            attackSurfaceScore = AppThreatAnalyzer.calculateAttackSurfaceScore(vectors),
            auditLogs = arr[11] as List<AuditLogEntity>,
            threats = threats,
            hosts = hosts,
            vulnerabilities = vulns,
            phishingChecks = arr[15] as List<PhishingEntity>,
            privacyItems = privacy,
            vaultItems = arr[17] as List<VaultEntity>,
            investigations = arr[18] as List<InvestigationEntity>,
            assistantMessages = arr[19] as List<AssistantMessageEntity>,
            alerts = arr[20] as List<SecurityAlertEntity>,
            apkScans = apkScans,
            blockedIps = blockedIps,
            blockedApks = blockedApks,
            settings = (arr[24] as AppSettingsEntity?) ?: AppSettingsEntity(),
        )
    }.stateIn(viewModelScope, SharingStarted.WhileSubscribed(5000), DashboardUiState())

    init {
        val ctx = getApplication<Application>()
        ThreatAlertNotifier.ensureChannel(ctx)
        viewModelScope.launch(Dispatchers.IO) {
            if (dao.countUsers() == 0) {
                dao.saveSettings(AppSettingsEntity())
            }
            val settings = dao.getSettingsOnce() ?: AppSettingsEntity()
            SelfDefenseEngine.schedulePeriodicGuard(ctx, settings.autoBackgroundGuard)
            _exitLogs.value = AppThreatAnalyzer.readHistoricalExitLogs(ctx)
            _selfDefenseChecks.value = SelfDefenseEngine.runSelfDefenseAudit(ctx, 0)
            refreshGuardFlagsInternal(ctx)
        }
        runRealDeviceScan(silent = true)
    }

    private fun refreshGuardFlagsInternal(ctx: Context) {
        _guardFlags.value = Triple(
            SelfDefenseEngine.isNotificationAccessEnabled(ctx),
            ThreatAlertNotifier.hasNotificationPermission(ctx),
            SelfDefenseEngine.isPeriodicGuardScheduled(ctx),
        )
    }

    fun refreshGuardStatus() {
        val ctx = getApplication<Application>()
        refreshGuardFlagsInternal(ctx)
        viewModelScope.launch(Dispatchers.IO) {
            val blocked = uiState.value.blockedIps.count { it.isBlocked }
            _selfDefenseChecks.value = SelfDefenseEngine.runSelfDefenseAudit(ctx, blocked)
        }
    }

    fun runSelfDefenseAudit() {
        viewModelScope.launch(Dispatchers.IO) {
            val ctx = getApplication<Application>()
            val blocked = uiState.value.blockedIps.count { it.isBlocked }
            val checks = SelfDefenseEngine.runSelfDefenseAudit(ctx, blocked)
            _selfDefenseChecks.value = checks
            refreshGuardFlagsInternal(ctx)
            if (checks.any { it.id == "self_hook" && it.status == "CRITICAL" }) {
                recordIntrusionAttempt(
                    ipOrText = "127.0.0.1",
                    reason = "Active Frida/hooking instrumentation port detected",
                    source = "Self-Defense",
                )
            }
            val critical = checks.count { it.status == "CRITICAL" }
            logAudit("SELF_DEFENSE", if (critical > 0) "CRITICAL" else "INFO", "Self-defense audit: $critical critical flaw(s).")
            postBanner(if (critical > 0) "Self-defense found $critical critical flaw(s)!" else "App self-defense checks healthy.", critical > 0)
        }
    }

    fun toggleAutoBackgroundGuard(enabled: Boolean) {
        viewModelScope.launch(Dispatchers.IO) {
            val ctx = getApplication<Application>()
            val current = dao.getSettingsOnce() ?: AppSettingsEntity()
            dao.saveSettings(current.copy(autoBackgroundGuard = enabled))
            SelfDefenseEngine.schedulePeriodicGuard(ctx, enabled)
            refreshGuardFlagsInternal(ctx)
            logAudit("AUTO_GUARD", "INFO", "Periodic background guard set to ${if (enabled) "ON" else "OFF"}.")
            postBanner(if (enabled) "Background auto-scanner enabled (runs every 30 min)." else "Background auto-scanner paused.")
        }
    }

    fun toggleAutoBlockAttackers(enabled: Boolean) {
        viewModelScope.launch(Dispatchers.IO) {
            val current = dao.getSettingsOnce() ?: AppSettingsEntity()
            dao.saveSettings(current.copy(autoBlockAttackers = enabled))
            logAudit("SELF_DEFENSE", "INFO", "Auto-block attacker IPs set to ${if (enabled) "ON" else "OFF"}.")
            postBanner(if (enabled) "Auto-block attacker IPs enabled." else "Auto-block attacker IPs disabled.")
        }
    }

    private suspend fun recordIntrusionAttempt(ipOrText: String, reason: String, source: String) {
        val ctx = getApplication<Application>()
        val ip = SelfDefenseEngine.extractSourceIpCandidate(ipOrText)
        val settings = dao.getSettingsOnce() ?: AppSettingsEntity()
        val existing = dao.getBlockedIp(ip)
        val shouldBlock = settings.autoBlockAttackers
        dao.upsertBlockedIp(
            BlockedIpEntity(
                id = existing?.id ?: 0,
                ipAddress = ip,
                reason = reason,
                source = source,
                attempts = (existing?.attempts ?: 0) + 1,
                isBlocked = shouldBlock || (existing?.isBlocked == true),
            ),
        )
        dao.insertAlert(
            SecurityAlertEntity(
                severity = "CRITICAL",
                title = if (shouldBlock) "Intrusion Blocked ($ip)" else "Intrusion Detected ($ip)",
                detail = "$source: $reason",
            ),
        )
        logAudit("INTRUSION", "CRITICAL", "$source detected attack from $ip — ${if (shouldBlock) "AUTO-BLOCKED" else "logged"}.")
        ThreatAlertNotifier.postThreatAlert(
            context = ctx,
            title = if (shouldBlock) "Attacker IP Blocked: $ip" else "Intrusion Detected: $ip",
            body = "$source — $reason",
            isCritical = true,
        )
    }

    fun blockIpManually(rawIp: String, reason: String) {
        val ip = rawIp.trim()
        val ipv4 = Regex("""^(?:(?:25[0-5]|2[0-4]\d|[01]?\d\d?)\.){3}(?:25[0-5]|2[0-4]\d|[01]?\d\d?)$""")
        if (!ipv4.matches(ip)) {
            postBanner("Enter a valid IPv4 address (e.g. 203.0.113.10).", true)
            return
        }
        viewModelScope.launch(Dispatchers.IO) {
            val existing = dao.getBlockedIp(ip)
            dao.upsertBlockedIp(
                BlockedIpEntity(
                    id = existing?.id ?: 0,
                    ipAddress = ip,
                    reason = reason.trim().ifEmpty { "Manually blocked by user" },
                    source = "Manual Block",
                    attempts = (existing?.attempts ?: 0) + 1,
                    isBlocked = true,
                ),
            )
            logAudit("IP_BLOCKED", "WARNING", "Blocked attacker IP indicator $ip.")
            postBanner("Blocked IP $ip in local firewall list.")
        }
    }

    fun toggleIpBlocked(id: Long, blocked: Boolean) {
        viewModelScope.launch(Dispatchers.IO) {
            dao.setIpBlocked(id, blocked)
            postBanner(if (blocked) "IP re-blocked." else "IP unblocked.")
        }
    }

    fun removeBlockedIp(id: Long) {
        viewModelScope.launch(Dispatchers.IO) {
            dao.deleteBlockedIp(id)
            postBanner("Removed entry from IP blocklist.")
        }
    }

    fun runRealDeviceScan(silent: Boolean = false) {
        if (_isScanning.value) return
        _isScanning.value = true
        viewModelScope.launch(Dispatchers.IO) {
            val ctx = getApplication<Application>()
            val snap = DeviceAuditor.runFullDeviceAudit(ctx)
            _liveSnapshot.value = snap
            _localInterfaces.value = SecurityEngines.localDeviceInterfaces()
            _exitLogs.value = AppThreatAnalyzer.readHistoricalExitLogs(ctx)

            SecurityEngines.scanAuthorizedLabHost("127.0.0.1")?.let { dao.upsertHost(it) }

            if (!silent || uiState.value.privacyItems.isEmpty()) {
                snap.installedAppsAudited.take(20).forEach { dao.insertPrivacy(it) }
            }

            if (!silent || uiState.value.alerts.isEmpty()) {
                snap.checks
                    .filter { it.status == "CRITICAL" || it.status == "WARN" }
                    .forEach { check ->
                        dao.insertAlert(
                            SecurityAlertEntity(
                                severity = check.status,
                                title = check.title,
                                detail = check.detail,
                            ),
                        )
                    }
            }

            val critCount = snap.installedAppsAudited.count { it.riskLevel == "CRITICAL" }
            val normCount = snap.installedAppsAudited.count { it.riskLevel != "CRITICAL" }
            logAudit(
                "DEVICE_SCAN",
                if (critCount > 0 || snap.postureScore < 60) "WARNING" else "INFO",
                "Live audit: score ${snap.postureScore}/100 · $critCount critical, $normCount normal apps · ${snap.enabledAccessibilityServices.size} A11y.",
            )
            _isScanning.value = false
            if (!silent) {
                postBanner("Scan complete: $critCount CRITICAL, $normCount NORMAL apps (Posture ${snap.postureScore}/100).", critCount > 0)
            }
        }
    }

    fun refreshLiveSnapshot() {
        viewModelScope.launch(Dispatchers.IO) {
            val ctx = getApplication<Application>()
            _liveSnapshot.value = DeviceAuditor.runFullDeviceAudit(ctx)
            _localInterfaces.value = SecurityEngines.localDeviceInterfaces()
            _exitLogs.value = AppThreatAnalyzer.readHistoricalExitLogs(ctx)
            val blocked = uiState.value.blockedIps.count { it.isBlocked }
            _selfDefenseChecks.value = SelfDefenseEngine.runSelfDefenseAudit(ctx, blocked)
            refreshGuardFlagsInternal(ctx)
        }
    }

    fun refreshExitLogs() {
        viewModelScope.launch(Dispatchers.IO) {
            val logs = AppThreatAnalyzer.readHistoricalExitLogs(getApplication())
            _exitLogs.value = logs
            postBanner("Refreshed ${logs.size} OS exit-reason log record(s).")
        }
    }

    fun scanApkUri(uri: Uri) {
        _subScreen.value = SubScreen.APK_LOGS
        _isScanning.value = true
        viewModelScope.launch(Dispatchers.IO) {
            val res = ApkScanner.scanApkUri(getApplication(), uri)
            _isScanning.value = false
            res.onSuccess { report ->
                val scan = report.entity
                val existingBlock = dao.findBlockedApk(scan.sha256, scan.packageName)
                dao.insertApkScan(scan)
                if (existingBlock != null) {
                    dao.insertAlert(
                        SecurityAlertEntity(
                            severity = "CRITICAL",
                            title = "Blocked APK Re-Opened: ${scan.fileName}",
                            detail = "${scan.packageName} matches locally blocked APK policy (${existingBlock.reason}).",
                        ),
                    )
                } else if (scan.riskScore >= 50) {
                    dao.insertAlert(
                        SecurityAlertEntity(
                            severity = if (scan.riskScore >= 65) "CRITICAL" else "WARNING",
                            title = "Risky APK: ${scan.fileName}",
                            detail = "${scan.verdict} (${scan.riskScore}/100) • ${scan.packageName}",
                        ),
                    )
                }
                logAudit(
                    "APK_SCAN",
                    if (existingBlock != null || scan.riskScore >= 65) "CRITICAL" else if (scan.riskScore >= 30) "WARNING" else "INFO",
                    "Pre-install APK scan: ${scan.fileName} (${scan.riskScore}/100)${if (existingBlock != null) " [PREVIOUSLY BLOCKED]" else ""}.",
                )
                _pendingApkDecision.value = PendingApkDecision(report, existingBlock)
                postBanner(
                    if (existingBlock != null) "WARNING: Previously blocked APK detected! Review decision below."
                    else "Review risk & permissions for ${scan.fileName} before installing.",
                    existingBlock != null || scan.riskScore >= 30,
                )
            }.onFailure { err ->
                postBanner("APK scan failed: ${err.message ?: "invalid file"}", true)
            }
        }
    }

    fun scanDeviceApkFolder(treeUri: Uri) {
        _subScreen.value = SubScreen.APK_LOGS
        _isScanning.value = true
        viewModelScope.launch(Dispatchers.IO) {
            val ctx = getApplication<Application>()
            runCatching {
                ctx.contentResolver.takePersistableUriPermission(
                    treeUri,
                    Intent.FLAG_GRANT_READ_URI_PERMISSION,
                )
            }
            val reports = ApkScanner.scanApksInFolderTree(ctx, treeUri, maxCount = 25)
            val decisions = reports.map { rep ->
                val blk = dao.findBlockedApk(rep.entity.sha256, rep.entity.packageName)
                dao.insertApkScan(rep.entity)
                PendingApkDecision(rep, blk)
            }
            _deviceApkResults.value = decisions
            _isScanning.value = false
            val risky = decisions.count { it.alreadyBlocked != null || it.report.entity.riskScore >= 30 }
            logAudit("APK_FOLDER_SCAN", if (risky > 0) "WARNING" else "INFO", "Scanned device folder: ${decisions.size} APK(s) found, $risky flagged.")
            postBanner(
                if (decisions.isEmpty()) "No .apk files found in the selected folder."
                else "Found ${decisions.size} APK(s) on device — $risky flagged. Tap any APK to Install or Block.",
                risky > 0,
            )
        }
    }

    fun reviewDeviceApk(item: PendingApkDecision) {
        val uriStr = item.report.sourceUri
        if (uriStr.isNullOrBlank()) {
            _pendingApkDecision.value = item
            return
        }
        scanApkUri(Uri.parse(uriStr))
    }

    fun approveAndInstallApk(context: Context) {
        val pending = _pendingApkDecision.value ?: return
        val scan = pending.report.entity
        val outcome = ApkScanner.launchPackageInstaller(context, pending.report)
        when (outcome.result) {
            InstallLaunchResult.LAUNCHED -> {
                viewModelScope.launch(Dispatchers.IO) {
                    logAudit("APK_INSTALL_HANDOFF", if (scan.riskScore >= 65) "WARNING" else "INFO", "User chose Install — opened Package Installer for ${scan.packageName}.")
                }
                _pendingApkDecision.value = null
                postBanner(outcome.message)
            }
            InstallLaunchResult.NEEDS_INSTALL_PERMISSION -> {
                ApkScanner.openUnknownAppSourcesSettings(context)
                postBanner(outcome.message, true)
            }
            InstallLaunchResult.INVALID_APK, InstallLaunchResult.FAILED -> {
                postBanner(outcome.message, true)
            }
        }
    }

    fun declineAndBlockApk() {
        val pending = _pendingApkDecision.value ?: return
        val scan = pending.report.entity
        ApkScanner.clearStagedApk(pending.report.stagedFilePath)
        _pendingApkDecision.value = null
        viewModelScope.launch(Dispatchers.IO) {
            dao.upsertBlockedApk(
                BlockedApkEntity(
                    packageName = scan.packageName,
                    fileName = scan.fileName,
                    sha256 = scan.sha256,
                    reason = "Declined & quarantined by user (${scan.verdict}, risk ${scan.riskScore}/100)",
                    riskScore = scan.riskScore,
                ),
            )
            dao.insertAlert(
                SecurityAlertEntity(
                    severity = "CRITICAL",
                    title = "APK Blocked Locally: ${scan.fileName}",
                    detail = "Quarantined ${scan.packageName} (SHA-256 ${scan.sha256.take(16)}…). Staged copy deleted.",
                ),
            )
            logAudit("APK_BLOCKED", "CRITICAL", "User declined install & blocked ${scan.packageName} locally (SHA-256: ${scan.sha256.take(16)}…).")
            postBanner("Deleted staged APK & blocked ${scan.packageName} locally (cannot block external app servers).", true)
        }
    }

    fun dismissApkDecision() {
        val pending = _pendingApkDecision.value
        ApkScanner.clearStagedApk(pending?.report?.stagedFilePath)
        _pendingApkDecision.value = null
    }

    fun unblockApk(id: Long) {
        viewModelScope.launch(Dispatchers.IO) {
            dao.deleteBlockedApk(id)
            logAudit("APK_UNBLOCKED", "INFO", "Removed APK #$id from local quarantine blocklist.")
            postBanner("Removed APK from local blocklist.")
        }
    }

    fun shareApkThreatReport(context: Context, decision: PendingApkDecision) {
        val scan = decision.report.entity
        val text = buildString {
            appendLine("AI CYBERSHIELD — SUSPICIOUS APK REPORT")
            appendLine("File: ${scan.fileName}")
            appendLine("Package: ${scan.packageName} (v${scan.versionName})")
            appendLine("SHA-256: ${scan.sha256}")
            appendLine("Risk Score: ${scan.riskScore}/100 — ${scan.verdict}")
            appendLine("Target SDK: ${scan.targetSdk} | Debuggable: ${scan.isDebuggable}")
            if (decision.report.criticalPermissions.isNotEmpty()) {
                appendLine("Critical Permissions: ${decision.report.criticalPermissions.joinToString(", ")}")
            }
            appendLine("Findings: ${scan.findings}")
        }
        val intent = Intent(Intent.ACTION_SEND).apply {
            type = "text/plain"
            putExtra(Intent.EXTRA_SUBJECT, "Suspicious APK Report: ${scan.packageName}")
            putExtra(Intent.EXTRA_TEXT, text)
        }
        context.startActivity(Intent.createChooser(intent, "Report Suspicious APK"))
    }

    fun scanLogFileUri(uri: Uri) {
        _isScanning.value = true
        viewModelScope.launch(Dispatchers.IO) {
            val ctx = getApplication<Application>()
            val name = try {
                ctx.contentResolver.query(uri, arrayOf(OpenableColumns.DISPLAY_NAME), null, null, null)?.use { c ->
                    if (c.moveToFirst()) c.getString(0) else null
                }
            } catch (_: Exception) {
                null
            } ?: "imported_log.txt"
            val text = try {
                ctx.contentResolver.openInputStream(uri)?.bufferedReader()?.use { reader ->
                    reader.readText().take(250_000)
                }.orEmpty()
            } catch (_: Exception) {
                ""
            }
            _isScanning.value = false
            if (text.isBlank()) {
                postBanner("Could not read text from '$name'.", true)
                return@launch
            }
            val result = AppThreatAnalyzer.analyzeImportedLogText(name, text)
            dao.insertThreat(result)
            if (result.riskScore >= 50) {
                dao.insertAlert(SecurityAlertEntity(severity = result.severity, title = result.category, detail = result.summary))
            }
            logAudit("LOG_FILE_SCAN", result.severity, "Scanned log file '$name': ${result.riskScore}/100.")
            postBanner("Scanned '$name': ${result.severity} (${result.riskScore}/100).", result.riskScore >= 50)
        }
    }

    fun importMessageFileUri(uri: Uri, channel: String) {
        viewModelScope.launch(Dispatchers.IO) {
            val ctx = getApplication<Application>()
            val text = try {
                ctx.contentResolver.openInputStream(uri)?.bufferedReader()?.use { it.readText().take(100_000) }.orEmpty()
            } catch (_: Exception) {
                ""
            }
            if (text.isBlank()) {
                postBanner("Unable to read text from selected message/email file.", true)
                return@launch
            }
            analyzeChannelMessage(channel, text)
        }
    }

    fun handleSharedText(sharedText: String) {
        val clean = sharedText.trim()
        if (clean.isEmpty()) return
        _subScreen.value = SubScreen.PHISHING
        analyzeChannelMessage("Auto", clean)
    }

    fun selectTab(tab: ShieldTab) {
        _selectedTab.value = tab
        _subScreen.value = SubScreen.NONE
        clearBanner()
    }

    fun openSubScreen(screen: SubScreen) {
        _subScreen.value = screen
        clearBanner()
    }

    fun closeSubScreen() {
        _subScreen.value = SubScreen.NONE
        clearBanner()
    }

    fun clearBanner() {
        _statusBanner.value = null
    }

    private fun postBanner(message: String, isError: Boolean = false) {
        _statusBanner.value = message to isError
    }

    private suspend fun logAudit(type: String, severity: String, summary: String) {
        if (uiState.value.settings.auditEnabled) {
            dao.insertAudit(AuditLogEntity(eventType = type, severity = severity, summary = summary))
        }
    }

    fun registerAccount(fullName: String, username: String, email: String, password: String) {
        if (fullName.trim().length < 2 || username.trim().length < 3 || !email.contains("@") || password.length < 8) {
            postBanner("Enter valid name, username (3+), email, and 8+ char password.", true)
            return
        }
        viewModelScope.launch(Dispatchers.IO) {
            if (dao.findUser(username.trim()) != null || dao.findUser(email.trim()) != null) {
                postBanner("An account with that username or email already exists.", true)
                return@launch
            }
            val hash = CryptoEngine.hashPassword(password)
            val user = UserEntity(
                username = username.trim(),
                email = email.trim().lowercase(),
                fullName = fullName.trim(),
                passwordHash = hash,
            )
            val id = dao.insertUser(user)
            _activeUser.value = user.copy(id = id)
            logAudit("AUTH_REGISTER", "INFO", "Created local account '${user.username}' (PBKDF2-SHA256).")
            postBanner("Account created & signed in.")
            _subScreen.value = SubScreen.NONE
        }
    }

    fun loginAccount(identifier: String, password: String) {
        if (identifier.isBlank() || password.isBlank()) {
            postBanner("Enter both username/email and password.", true)
            return
        }
        viewModelScope.launch(Dispatchers.IO) {
            val user = dao.findUser(identifier.trim())
            if (user == null) {
                logAudit("AUTH_FAILED", "WARNING", "Login failed for unknown account.")
                postBanner("Invalid credentials.", true)
                return@launch
            }
            val now = System.currentTimeMillis()
            if (user.lockedUntilMs > now) {
                val mins = ((user.lockedUntilMs - now) / 60_000L) + 1L
                postBanner("Account temporarily locked. Try again in ${mins}m.", true)
                return@launch
            }
            if (!CryptoEngine.verifyPassword(password, user.passwordHash)) {
                val attempts = user.failedAttempts + 1
                val maxA = uiState.value.settings.maxFailedAttempts
                val lockUntil = if (attempts >= maxA) now + uiState.value.settings.lockoutMinutes * 60_000L else 0L
                dao.updateLockState(user.id, attempts, lockUntil)
                logAudit(
                    if (lockUntil > 0) "AUTH_LOCKED" else "AUTH_FAILED",
                    if (lockUntil > 0) "CRITICAL" else "WARNING",
                    "Failed login $attempts/$maxA for '${user.username}'.",
                )
                if (lockUntil > 0) {
                    recordIntrusionAttempt(
                        ipOrText = "",
                        reason = "Brute-force lockout triggered on account '${user.username}' ($attempts failed attempts)",
                        source = "Auth Defense",
                    )
                }
                postBanner(if (lockUntil > 0) "Account locked & intrusion source blocked." else "Invalid credentials.", true)
                return@launch
            }
            dao.updateLockState(user.id, 0, 0L)
            _activeUser.value = user.copy(failedAttempts = 0, lockedUntilMs = 0L)
            logAudit("AUTH_LOGIN", "INFO", "Signed in as '${user.username}'.")
            postBanner("Signed in as ${user.fullName}.")
            _subScreen.value = SubScreen.NONE
        }
    }

    fun signOut() {
        val name = _activeUser.value?.username ?: "user"
        _activeUser.value = null
        viewModelScope.launch(Dispatchers.IO) {
            logAudit("AUTH_LOGOUT", "INFO", "Signed out '$name'.")
        }
        postBanner("Signed out safely.")
    }

    fun analyzeThreatLogs(rawLogs: String) {
        if (rawLogs.isBlank()) {
            postBanner("Paste log lines to analyze.", true)
            return
        }
        viewModelScope.launch(Dispatchers.IO) {
            val result = AppThreatAnalyzer.analyzeImportedLogText("Pasted Logs", rawLogs)
            dao.insertThreat(result)
            if (result.riskScore >= 50) {
                dao.insertAlert(SecurityAlertEntity(severity = result.severity, title = result.category, detail = result.summary))
            }
            logAudit("THREAT_SCAN", result.severity, "Analyzed logs: ${result.riskScore}/100 (${result.category}).")
            postBanner("${result.severity} (${result.riskScore}/100) — ${result.summary}", result.riskScore >= 60)
        }
    }

    fun scanAuthorizedHost(targetIp: String, confirmed: Boolean) {
        if (!confirmed) {
            postBanner("Confirm you own or are authorized to check this host.", true)
            return
        }
        _isScanning.value = true
        viewModelScope.launch(Dispatchers.IO) {
            val blocked = dao.getBlockedIp(targetIp.trim())
            if (blocked?.isBlocked == true) {
                _isScanning.value = false
                postBanner("Blocked IP ${targetIp.trim()} cannot be scanned while quarantined.", true)
                return@launch
            }
            _localInterfaces.value = SecurityEngines.localDeviceInterfaces()
            val host = SecurityEngines.scanAuthorizedLabHost(targetIp)
            _isScanning.value = false
            if (host == null) {
                postBanner("Built-in checks allow loopback or private RFC1918 IPs only.", true)
                return@launch
            }
            dao.upsertHost(host)
            logAudit("NET_CHECK", "INFO", "Checked authorized host ${host.ipAddress} (ports: ${host.openPorts}).")
            postBanner("Checked ${host.ipAddress}: open ports = ${host.openPorts}")
        }
    }

    fun importNmap(rawNmap: String) {
        if (rawNmap.isBlank()) {
            postBanner("Paste Nmap XML or stdout text to import.", true)
            return
        }
        viewModelScope.launch(Dispatchers.IO) {
            val hosts = SecurityEngines.parseNmapOutput(rawNmap)
            if (hosts.isEmpty()) {
                postBanner("No valid hosts found (or unsafe XML DTD rejected).", true)
                return@launch
            }
            hosts.forEach { dao.upsertHost(it) }
            val vulns = SecurityEngines.analyzeVulnerabilities(rawNmap)
            vulns.forEach { dao.insertVulnerability(it) }
            logAudit("NMAP_IMPORT", "INFO", "Imported ${hosts.size} host(s) & ${vulns.size} vulnerability check(s).")
            postBanner("Imported ${hosts.size} host(s) and flagged ${vulns.size} exposure(s).")
        }
    }

    fun scanVulnerabilities(input: String) {
        if (input.isBlank()) {
            postBanner("Paste code, config, or service banners to scan.", true)
            return
        }
        viewModelScope.launch(Dispatchers.IO) {
            val findings = SecurityEngines.analyzeVulnerabilities(input)
            findings.forEach { dao.insertVulnerability(it) }
            if (findings.any { it.severity == "CRITICAL" || it.severity == "HIGH" }) {
                dao.insertAlert(SecurityAlertEntity(severity = "HIGH", title = "Vulnerability Review", detail = "Found ${findings.size} issue(s) requiring remediation."))
            }
            logAudit("VULN_SCAN", if (findings.isNotEmpty()) "WARNING" else "INFO", "Passive scan returned ${findings.size} finding(s).")
            postBanner(if (findings.isEmpty()) "No known risky patterns matched." else "Found ${findings.size} finding(s) — saved below.", findings.isNotEmpty())
        }
    }

    fun analyzePhishing(input: String) = analyzeChannelMessage("Auto", input)

    fun analyzeChannelMessage(channel: String, input: String) {
        if (input.isBlank()) {
            postBanner("Enter a URL, email, WhatsApp, Instagram, or SMS message.", true)
            return
        }
        viewModelScope.launch(Dispatchers.IO) {
            val result = AppThreatAnalyzer.analyzeChannelMessage(channel, input)
            dao.insertPhishing(result)
            if (result.riskScore >= 60) {
                dao.insertAlert(SecurityAlertEntity(severity = "HIGH", title = "Scam / Phishing (${result.inputKind})", detail = result.verdict))
            }
            logAudit("PHISHING_CHECK", if (result.riskScore >= 60) "HIGH" else "INFO", "${result.inputKind}: ${result.riskScore}/100")
            postBanner("${result.inputKind}: ${result.verdict} (${result.riskScore}/100)", result.riskScore >= 60)
        }
    }

    fun scanClipboardText(text: String) {
        if (text.isBlank()) {
            postBanner("Clipboard is empty. Copy a link, email, or chat message first.", true)
            return
        }
        analyzeChannelMessage("Auto", text)
    }

    fun auditPrivacyApp(appName: String, category: String, permissions: String) {
        if (appName.isBlank()) {
            postBanner("Enter an app or service name to audit.", true)
            return
        }
        viewModelScope.launch(Dispatchers.IO) {
            val item = SecurityEngines.auditPrivacy(appName, category, permissions)
            dao.insertPrivacy(item)
            logAudit("PRIVACY_AUDIT", if (item.riskScore >= 70) "WARNING" else "INFO", "Audited '${item.appName}': ${item.riskLevel}.")
            postBanner("${item.appName}: ${item.riskLevel} (${item.riskScore}/100)", item.riskScore >= 70)
        }
    }

    fun saveVaultEntry(key: String, secret: String, passphrase: String) {
        if (key.isBlank() || secret.isBlank() || passphrase.length < 6) {
            postBanner("Key, secret text, and 6+ char passphrase are required.", true)
            return
        }
        viewModelScope.launch(Dispatchers.IO) {
            val encrypted = CryptoEngine.encrypt(secret, passphrase)
            dao.upsertVault(VaultEntity(itemKey = key.trim(), ciphertext = encrypted))
            _lastVaultPlaintext.value = null
            logAudit("VAULT_WRITE", "INFO", "Encrypted entry '${key.trim()}' with AES-256-GCM.")
            postBanner("Encrypted & saved '${key.trim()}'.")
        }
    }

    fun readVaultEntry(key: String, passphrase: String) {
        if (key.isBlank() || passphrase.isBlank()) {
            postBanner("Enter both key name and passphrase.", true)
            return
        }
        viewModelScope.launch(Dispatchers.IO) {
            val item = dao.getVaultItem(key.trim())
            if (item == null) {
                postBanner("No vault entry found for '${key.trim()}'.", true)
                return@launch
            }
            val plain = CryptoEngine.decrypt(item.ciphertext, passphrase)
            if (plain == null) {
                _lastVaultPlaintext.value = null
                recordIntrusionAttempt(
                    ipOrText = "",
                    reason = "Failed vault decrypt / possible ciphertext tamper attempt on key '${key.trim()}'",
                    source = "Vault Defense",
                )
                postBanner("Incorrect passphrase or tampered ciphertext (logged & guarded).", true)
                return@launch
            }
            _lastVaultPlaintext.value = plain
            postBanner("Decrypted '${key.trim()}'.")
        }
    }

    fun runInvestigation(title: String, rawLogs: String, watchlist: String) {
        if (rawLogs.isBlank()) {
            postBanner("Paste firewall or server log lines.", true)
            return
        }
        viewModelScope.launch(Dispatchers.IO) {
            val inv = SecurityEngines.investigateLogs(title, rawLogs, watchlist)
            dao.insertInvestigation(inv)
            logAudit("INVESTIGATION", "INFO", "Created investigation '${inv.title}'.")
            postBanner("Extracted IOCs and built report for '${inv.title}'.")
        }
    }

    fun askAssistant(prompt: String, docSnippet: String = "") {
        if (prompt.isBlank()) {
            postBanner("Enter a cybersecurity question.", true)
            return
        }
        viewModelScope.launch(Dispatchers.IO) {
            val s = uiState.value
            val summary = "${s.hosts.size} hosts, ${s.vulnerabilities.size} vulns, ${s.threats.size} threats, ${s.apkScans.size} APK scans, ${s.phishingChecks.size} scam checks, Attack Surface ${s.attackSurfaceScore}/100."
            dao.insertAssistantMessage(AssistantMessageEntity(isUser = true, content = prompt.trim()))
            val (reply, flagged) = SecurityEngines.assistantReply(prompt, docSnippet, summary)
            dao.insertAssistantMessage(AssistantMessageEntity(isUser = false, content = reply, injectionFlagged = flagged))
            if (flagged) {
                recordIntrusionAttempt(
                    ipOrText = "$prompt $docSnippet",
                    reason = "Prompt-injection attack blocked in AI Assistant",
                    source = "Injection Shield",
                )
                postBanner("Prompt-injection shield triggered, logged & isolated.", true)
            }
        }
    }

    fun resolveAlert(alertId: Long) {
        viewModelScope.launch(Dispatchers.IO) {
            dao.updateAlertStatus(alertId, "resolved")
            logAudit("ALERT_RESOLVED", "INFO", "User confirmed and resolved alert #$alertId.")
            postBanner("Alert resolved with your confirmation.")
        }
    }

    fun updateSettings(oledMode: Boolean, timeoutMin: Int, maxAttempts: Int, auditEnabled: Boolean) {
        viewModelScope.launch(Dispatchers.IO) {
            val existing = dao.getSettingsOnce() ?: AppSettingsEntity()
            val safe = existing.copy(
                id = 1,
                oledMode = oledMode,
                sessionTimeoutMinutes = timeoutMin.coerceIn(5, 1440),
                maxFailedAttempts = maxAttempts.coerceIn(3, 20),
                auditEnabled = auditEnabled,
            )
            dao.saveSettings(safe)
            dao.insertAudit(AuditLogEntity(eventType = "SETTINGS_SAVED", severity = "INFO", summary = "Updated theme & security policy."))
            postBanner("Settings saved on device.")
        }
    }

    fun shareSecurityReport(context: Context) {
        val s = uiState.value
        val text = buildString {
            appendLine("AI CYBERSHIELD — DEVICE SECURITY REPORT")
            appendLine("Posture: ${s.liveSnapshot?.postureScore ?: "—"} | Attack Surface: ${s.attackSurfaceScore}/100")
            appendLine("Visible Apps: ${s.liveSnapshot?.totalVisibleAppsCount ?: 0} | Flagged: ${s.privacyItems.size}")
            appendLine("APK Scans: ${s.apkScans.size} | Threats/Logs: ${s.threats.size}")
            appendLine("Scam/Email/Chat Checks: ${s.phishingChecks.size} | Vulnerabilities: ${s.vulnerabilities.size}")
            appendLine("Hosts: ${s.hosts.size} | Open Alerts: ${s.alerts.count { it.status == "open" }}")
            appendLine()
            s.apkScans.take(3).forEach { appendLine("[APK ${it.riskScore}/100] ${it.fileName}: ${it.verdict}") }
            s.attackerVectors.filter { it.severity != "DEFENDED" }.take(4).forEach { appendLine("[${it.tactic} - ${it.severity}] ${it.title}: ${it.evidence}") }
            appendLine("\nNote: IP addresses are network indicators, not proof of personal identity.")
        }
        val intent = Intent(Intent.ACTION_SEND).apply {
            type = "text/plain"
            putExtra(Intent.EXTRA_SUBJECT, "AI CyberShield Security Report")
            putExtra(Intent.EXTRA_TEXT, text)
        }
        context.startActivity(Intent.createChooser(intent, "Export Security Report"))
    }
}
