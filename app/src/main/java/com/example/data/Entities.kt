package com.example.data

import androidx.room.Entity
import androidx.room.Index
import androidx.room.PrimaryKey

@Entity(tableName = "users", indices = [Index(value = ["username"], unique = true)])
data class UserEntity(
    @PrimaryKey(autoGenerate = true) val id: Long = 0,
    val username: String,
    val email: String,
    val fullName: String,
    val passwordHash: String,
    val failedAttempts: Int = 0,
    val lockedUntilMs: Long = 0,
    val createdAtMs: Long = System.currentTimeMillis(),
)

@Entity(tableName = "audit_logs")
data class AuditLogEntity(
    @PrimaryKey(autoGenerate = true) val id: Long = 0,
    val eventType: String,
    val severity: String,
    val summary: String,
    val createdAtMs: Long = System.currentTimeMillis(),
)

@Entity(tableName = "threat_history")
data class ThreatEntity(
    @PrimaryKey(autoGenerate = true) val id: Long = 0,
    val category: String,
    val riskScore: Int,
    val severity: String,
    val summary: String,
    val recommendations: String,
    val createdAtMs: Long = System.currentTimeMillis(),
)

@Entity(tableName = "network_hosts", indices = [Index(value = ["ipAddress"], unique = true)])
data class NetworkHostEntity(
    @PrimaryKey(autoGenerate = true) val id: Long = 0,
    val ipAddress: String,
    val hostname: String,
    val macAddress: String,
    val openPorts: String,
    val source: String,
    val notes: String,
    val lastSeenMs: Long = System.currentTimeMillis(),
)

@Entity(tableName = "vulnerabilities")
data class VulnerabilityEntity(
    @PrimaryKey(autoGenerate = true) val id: Long = 0,
    val target: String,
    val title: String,
    val severity: String,
    val cveOrCwe: String,
    val remediation: String,
    val createdAtMs: Long = System.currentTimeMillis(),
)

@Entity(tableName = "phishing_checks")
data class PhishingEntity(
    @PrimaryKey(autoGenerate = true) val id: Long = 0,
    val indicator: String,
    val inputKind: String,
    val verdict: String,
    val riskScore: Int,
    val reasons: String,
    val createdAtMs: Long = System.currentTimeMillis(),
)

@Entity(tableName = "privacy_items")
data class PrivacyEntity(
    @PrimaryKey(autoGenerate = true) val id: Long = 0,
    val appName: String,
    val category: String,
    val permissions: String,
    val riskScore: Int,
    val riskLevel: String,
    val recommendation: String,
    val createdAtMs: Long = System.currentTimeMillis(),
)

@Entity(tableName = "vault_items", indices = [Index(value = ["itemKey"], unique = true)])
data class VaultEntity(
    @PrimaryKey(autoGenerate = true) val id: Long = 0,
    val itemKey: String,
    val ciphertext: String,
    val updatedAtMs: Long = System.currentTimeMillis(),
)

@Entity(tableName = "investigations")
data class InvestigationEntity(
    @PrimaryKey(autoGenerate = true) val id: Long = 0,
    val title: String,
    val facts: String,
    val intelMatches: String,
    val hypotheses: String,
    val iocSummary: String,
    val createdAtMs: Long = System.currentTimeMillis(),
)

@Entity(tableName = "assistant_messages")
data class AssistantMessageEntity(
    @PrimaryKey(autoGenerate = true) val id: Long = 0,
    val isUser: Boolean,
    val content: String,
    val injectionFlagged: Boolean = false,
    val createdAtMs: Long = System.currentTimeMillis(),
)

@Entity(tableName = "security_alerts")
data class SecurityAlertEntity(
    @PrimaryKey(autoGenerate = true) val id: Long = 0,
    val severity: String,
    val title: String,
    val detail: String,
    val status: String = "open",
    val createdAtMs: Long = System.currentTimeMillis(),
)

@Entity(tableName = "app_settings")
data class AppSettingsEntity(
    @PrimaryKey val id: Int = 1,
    val oledMode: Boolean = false,
    val sessionTimeoutMinutes: Int = 30,
    val maxFailedAttempts: Int = 5,
    val lockoutMinutes: Int = 15,
    val auditEnabled: Boolean = true,
    val autoBackgroundGuard: Boolean = true,
    val autoBlockAttackers: Boolean = true,
)

@Entity(tableName = "apk_scans")
data class ApkScanEntity(
    @PrimaryKey(autoGenerate = true) val id: Long = 0,
    val fileName: String,
    val packageName: String,
    val versionName: String,
    val sha256: String,
    val installerRisk: String,
    val targetSdk: Int,
    val isDebuggable: Boolean,
    val dexCount: Int,
    val nativeLibsCount: Int,
    val riskScore: Int,
    val verdict: String,
    val findings: String,
    val createdAtMs: Long = System.currentTimeMillis(),
)

@Entity(tableName = "blocked_ips", indices = [Index(value = ["ipAddress"], unique = true)])
data class BlockedIpEntity(
    @PrimaryKey(autoGenerate = true) val id: Long = 0,
    val ipAddress: String,
    val reason: String,
    val source: String,
    val attempts: Int = 1,
    val isBlocked: Boolean = true,
    val createdAtMs: Long = System.currentTimeMillis(),
)

@Entity(tableName = "blocked_apks", indices = [Index(value = ["sha256"], unique = true)])
data class BlockedApkEntity(
    @PrimaryKey(autoGenerate = true) val id: Long = 0,
    val packageName: String,
    val fileName: String,
    val sha256: String,
    val reason: String,
    val riskScore: Int,
    val createdAtMs: Long = System.currentTimeMillis(),
)



