package com.example.data

import android.content.Context
import androidx.room.Dao
import androidx.room.Database
import androidx.room.Insert
import androidx.room.OnConflictStrategy
import androidx.room.Query
import androidx.room.Room
import androidx.room.RoomDatabase
import kotlinx.coroutines.flow.Flow

@Dao
interface CyberShieldDao {
    @Insert(onConflict = OnConflictStrategy.ABORT)
    suspend fun insertUser(user: UserEntity): Long

    @Query("SELECT * FROM users WHERE LOWER(username) = LOWER(:id) OR LOWER(email) = LOWER(:id) LIMIT 1")
    suspend fun findUser(id: String): UserEntity?

    @Query("UPDATE users SET failedAttempts = :attempts, lockedUntilMs = :lockedUntil WHERE id = :userId")
    suspend fun updateLockState(userId: Long, attempts: Int, lockedUntil: Long)

    @Query("UPDATE users SET passwordHash = :hash WHERE id = :userId")
    suspend fun updatePassword(userId: Long, hash: String)

    @Query("SELECT COUNT(*) FROM users")
    suspend fun countUsers(): Int

    @Insert
    suspend fun insertAudit(log: AuditLogEntity)

    @Query("SELECT * FROM audit_logs ORDER BY id DESC LIMIT 40")
    fun observeAuditLogs(): Flow<List<AuditLogEntity>>

    @Insert
    suspend fun insertThreat(item: ThreatEntity)

    @Query("SELECT * FROM threat_history ORDER BY id DESC LIMIT 40")
    fun observeThreats(): Flow<List<ThreatEntity>>

    @Insert(onConflict = OnConflictStrategy.REPLACE)
    suspend fun upsertHost(host: NetworkHostEntity)

    @Query("SELECT * FROM network_hosts ORDER BY lastSeenMs DESC LIMIT 60")
    fun observeHosts(): Flow<List<NetworkHostEntity>>

    @Insert
    suspend fun insertVulnerability(item: VulnerabilityEntity)

    @Query("SELECT * FROM vulnerabilities ORDER BY id DESC LIMIT 60")
    fun observeVulnerabilities(): Flow<List<VulnerabilityEntity>>

    @Insert
    suspend fun insertPhishing(item: PhishingEntity)

    @Query("SELECT * FROM phishing_checks ORDER BY id DESC LIMIT 40")
    fun observePhishing(): Flow<List<PhishingEntity>>

    @Insert
    suspend fun insertPrivacy(item: PrivacyEntity)

    @Query("SELECT * FROM privacy_items ORDER BY id DESC LIMIT 40")
    fun observePrivacy(): Flow<List<PrivacyEntity>>

    @Insert(onConflict = OnConflictStrategy.REPLACE)
    suspend fun upsertVault(item: VaultEntity)

    @Query("SELECT * FROM vault_items WHERE itemKey = :key LIMIT 1")
    suspend fun getVaultItem(key: String): VaultEntity?

    @Query("SELECT * FROM vault_items ORDER BY updatedAtMs DESC")
    fun observeVaultItems(): Flow<List<VaultEntity>>

    @Insert
    suspend fun insertInvestigation(item: InvestigationEntity)

    @Query("SELECT * FROM investigations ORDER BY id DESC LIMIT 30")
    fun observeInvestigations(): Flow<List<InvestigationEntity>>

    @Insert
    suspend fun insertAssistantMessage(msg: AssistantMessageEntity)

    @Query("SELECT * FROM assistant_messages ORDER BY id ASC LIMIT 60")
    fun observeAssistantMessages(): Flow<List<AssistantMessageEntity>>

    @Insert
    suspend fun insertAlert(alert: SecurityAlertEntity)

    @Query("UPDATE security_alerts SET status = :status WHERE id = :id")
    suspend fun updateAlertStatus(id: Long, status: String)

    @Query("SELECT * FROM security_alerts ORDER BY id DESC LIMIT 40")
    fun observeAlerts(): Flow<List<SecurityAlertEntity>>

    @Insert
    suspend fun insertApkScan(scan: ApkScanEntity)

    @Query("SELECT * FROM apk_scans ORDER BY id DESC LIMIT 40")
    fun observeApkScans(): Flow<List<ApkScanEntity>>

    @Insert(onConflict = OnConflictStrategy.REPLACE)
    suspend fun upsertBlockedIp(item: BlockedIpEntity)

    @Query("SELECT * FROM blocked_ips WHERE ipAddress = :ip LIMIT 1")
    suspend fun getBlockedIp(ip: String): BlockedIpEntity?

    @Query("UPDATE blocked_ips SET isBlocked = :blocked WHERE id = :id")
    suspend fun setIpBlocked(id: Long, blocked: Boolean)

    @Query("DELETE FROM blocked_ips WHERE id = :id")
    suspend fun deleteBlockedIp(id: Long)

    @Query("SELECT * FROM blocked_ips ORDER BY createdAtMs DESC LIMIT 60")
    fun observeBlockedIps(): Flow<List<BlockedIpEntity>>

    @Insert(onConflict = OnConflictStrategy.REPLACE)
    suspend fun upsertBlockedApk(item: BlockedApkEntity)

    @Query("SELECT * FROM blocked_apks WHERE sha256 = :sha256 OR (packageName = :pkg AND packageName != 'Unknown (invalid/corrupted manifest)') LIMIT 1")
    suspend fun findBlockedApk(sha256: String, pkg: String): BlockedApkEntity?

    @Query("DELETE FROM blocked_apks WHERE id = :id")
    suspend fun deleteBlockedApk(id: Long)

    @Query("SELECT * FROM blocked_apks ORDER BY createdAtMs DESC LIMIT 60")
    fun observeBlockedApks(): Flow<List<BlockedApkEntity>>

    @Insert(onConflict = OnConflictStrategy.REPLACE)
    suspend fun saveSettings(settings: AppSettingsEntity)

    @Query("SELECT * FROM app_settings WHERE id = 1 LIMIT 1")
    fun observeSettings(): Flow<AppSettingsEntity?>

    @Query("SELECT * FROM app_settings WHERE id = 1 LIMIT 1")
    suspend fun getSettingsOnce(): AppSettingsEntity?
}

@Database(
    entities = [
        UserEntity::class,
        AuditLogEntity::class,
        ThreatEntity::class,
        NetworkHostEntity::class,
        VulnerabilityEntity::class,
        PhishingEntity::class,
        PrivacyEntity::class,
        VaultEntity::class,
        InvestigationEntity::class,
        AssistantMessageEntity::class,
        SecurityAlertEntity::class,
        AppSettingsEntity::class,
        ApkScanEntity::class,
        BlockedIpEntity::class,
        BlockedApkEntity::class,
    ],
    version = 4,
    exportSchema = false,
)
abstract class CyberShieldDatabase : RoomDatabase() {
    abstract fun dao(): CyberShieldDao

    companion object {
        @Volatile
        private var instance: CyberShieldDatabase? = null

        fun getInstance(context: Context): CyberShieldDatabase {
            return instance ?: synchronized(this) {
                instance ?: Room.databaseBuilder(
                    context.applicationContext,
                    CyberShieldDatabase::class.java,
                    "ai_cybershield.db",
                ).fallbackToDestructiveMigration(true).build().also { instance = it }
            }
        }
    }
}
