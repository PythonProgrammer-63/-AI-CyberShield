package com.example.security

import android.app.job.JobParameters
import android.app.job.JobService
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
 * Periodic background security scan driven by Android's official JobScheduler.
 * Checks installed apps for CRITICAL malicious/data-stealing indicators and
 * runs self-defense tampering checks (root, Frida ports, backup/debug status).
 */
class PeriodicSecurityJobService : JobService() {
    private val scope = CoroutineScope(SupervisorJob() + Dispatchers.IO)

    override fun onStartJob(params: JobParameters?): Boolean {
        scope.launch {
            try {
                val dao = CyberShieldDatabase.getInstance(applicationContext).dao()
                val settings = dao.getSettingsOnce()
                if (settings?.autoBackgroundGuard == false) {
                    jobFinished(params, false)
                    return@launch
                }

                val snap = DeviceAuditor.runFullDeviceAudit(applicationContext)
                val criticalApps = snap.installedAppsAudited.filter { it.riskLevel == "CRITICAL" }
                val selfChecks = SelfDefenseEngine.runSelfDefenseAudit(applicationContext, 0)
                val criticalSelf = selfChecks.filter { it.status == "CRITICAL" }

                if (criticalSelf.any { it.id == "self_hook" }) {
                    val ip = "127.0.0.1"
                    val existing = dao.getBlockedIp(ip)
                    dao.upsertBlockedIp(
                        BlockedIpEntity(
                            id = existing?.id ?: 0,
                            ipAddress = ip,
                            reason = "Active Frida/hooking loopback port detected in background scan",
                            source = "Self-Defense",
                            attempts = (existing?.attempts ?: 0) + 1,
                            isBlocked = settings?.autoBlockAttackers ?: true,
                        ),
                    )
                }

                if (criticalApps.isNotEmpty() || criticalSelf.isNotEmpty()) {
                    val detail = buildString {
                        if (criticalApps.isNotEmpty()) {
                            append("${criticalApps.size} CRITICAL app(s): ${criticalApps.take(3).joinToString(", ") { it.appName }}. ")
                        }
                        if (criticalSelf.isNotEmpty()) {
                            append("${criticalSelf.size} app/device flaw(s): ${criticalSelf.joinToString(", ") { it.title }}.")
                        }
                    }.trim()

                    dao.insertAlert(
                        SecurityAlertEntity(
                            severity = "CRITICAL",
                            title = "Background Guard Alert",
                            detail = detail,
                        ),
                    )
                    dao.insertAudit(
                        AuditLogEntity(
                            eventType = "AUTO_BG_SCAN",
                            severity = "CRITICAL",
                            summary = detail.take(180),
                        ),
                    )
                    ThreatAlertNotifier.postThreatAlert(
                        context = applicationContext,
                        title = "AI CyberShield: Critical Threat Found",
                        body = detail,
                        isCritical = true,
                    )
                } else {
                    dao.insertAudit(
                        AuditLogEntity(
                            eventType = "AUTO_BG_SCAN",
                            severity = "INFO",
                            summary = "Background check clean — Posture ${snap.postureScore}/100, all checked apps NORMAL.",
                        ),
                    )
                }
            } finally {
                jobFinished(params, false)
            }
        }
        return true
    }

    override fun onStopJob(params: JobParameters?): Boolean {
        scope.cancel()
        return true
    }
}
