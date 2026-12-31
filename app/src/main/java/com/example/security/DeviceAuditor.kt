package com.example.security

import android.accessibilityservice.AccessibilityServiceInfo
import android.app.AppOpsManager
import android.app.KeyguardManager
import android.app.usage.UsageStatsManager
import android.content.Context
import android.content.Intent
import android.content.pm.ApplicationInfo
import android.content.pm.PackageManager
import android.net.ConnectivityManager
import android.net.NetworkCapabilities
import android.os.Build
import android.os.Process
import android.provider.Settings
import android.view.accessibility.AccessibilityManager
import com.example.data.PrivacyEntity
import java.io.File

data class DeviceCheck(
    val id: String,
    val title: String,
    val status: String, // "PASS" | "WARN" | "CRITICAL" | "INFO"
    val detail: String,
    val remediation: String,
)

data class AppUsageRecord(
    val packageName: String,
    val appLabel: String,
    val foregroundMinutes: Long,
    val lastUsedMs: Long,
    val isSystemApp: Boolean,
)

data class AccessibilityAuditItem(
    val label: String,
    val packageName: String,
    val serviceId: String,
    val capabilities: String,
)

data class LiveDeviceSnapshot(
    val postureScore: Int,
    val osSummary: String,
    val securityPatch: String,
    val networkTransport: String,
    val vpnActive: Boolean,
    val usageAccessGranted: Boolean,
    val checks: List<DeviceCheck>,
    val enabledAccessibilityServices: List<AccessibilityAuditItem>,
    val installedAppsAudited: List<PrivacyEntity>,
    val socialAppsExposure: List<PrivacyEntity> = emptyList(),
    val totalVisibleAppsCount: Int = 0,
    val recentAppActivity: List<AppUsageRecord>,
    val scannedAtMs: Long = System.currentTimeMillis(),
)

/**
 * Real, live Android device security & activity auditor using official OS APIs:
 * - KeyguardManager, Settings.Global/Secure, ConnectivityManager, Build
 * - PackageManager (Play-compliant <queries> launcher visibility)
 * - AccessibilityManager (read-only audit of enabled accessibility services)
 * - UsageStatsManager (official consented app-activity monitoring via Usage Access)
 */
object DeviceAuditor {

    fun hasUsageAccess(context: Context): Boolean {
        return try {
            val appOps = context.getSystemService(Context.APP_OPS_SERVICE) as? AppOpsManager ?: return false
            val mode = if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.Q) {
                appOps.unsafeCheckOpNoThrow(AppOpsManager.OPSTR_GET_USAGE_STATS, Process.myUid(), context.packageName)
            } else {
                @Suppress("DEPRECATION")
                appOps.checkOpNoThrow(AppOpsManager.OPSTR_GET_USAGE_STATS, Process.myUid(), context.packageName)
            }
            mode == AppOpsManager.MODE_ALLOWED
        } catch (_: Exception) {
            false
        }
    }

    fun openUsageAccessSettings(context: Context) {
        val intent = Intent(Settings.ACTION_USAGE_ACCESS_SETTINGS).apply {
            addFlags(Intent.FLAG_ACTIVITY_NEW_TASK)
        }
        try {
            context.startActivity(intent)
        } catch (_: Exception) {
            context.startActivity(
                Intent(Settings.ACTION_SETTINGS).addFlags(Intent.FLAG_ACTIVITY_NEW_TASK),
            )
        }
    }

    fun openAccessibilitySettings(context: Context) {
        val intent = Intent(Settings.ACTION_ACCESSIBILITY_SETTINGS).apply {
            addFlags(Intent.FLAG_ACTIVITY_NEW_TASK)
        }
        try {
            context.startActivity(intent)
        } catch (_: Exception) {
            context.startActivity(
                Intent(Settings.ACTION_SETTINGS).addFlags(Intent.FLAG_ACTIVITY_NEW_TASK),
            )
        }
    }

    fun openSecuritySettings(context: Context) {
        val intent = Intent(Settings.ACTION_SECURITY_SETTINGS).apply {
            addFlags(Intent.FLAG_ACTIVITY_NEW_TASK)
        }
        try {
            context.startActivity(intent)
        } catch (_: Exception) {
            context.startActivity(
                Intent(Settings.ACTION_SETTINGS).addFlags(Intent.FLAG_ACTIVITY_NEW_TASK),
            )
        }
    }

    fun runFullDeviceAudit(context: Context): LiveDeviceSnapshot {
        val checks = mutableListOf<DeviceCheck>()

        // 1. Screen Lock Protection
        val keyguard = context.getSystemService(Context.KEYGUARD_SERVICE) as? KeyguardManager
        val isDeviceSecure = keyguard?.isDeviceSecure == true
        checks += DeviceCheck(
            id = "screen_lock",
            title = "Screen Lock & Biometrics",
            status = if (isDeviceSecure) "PASS" else "CRITICAL",
            detail = if (isDeviceSecure) "Device PIN, pattern, password, or biometric lock is enabled." else "No secure lock screen detected on this device.",
            remediation = if (isDeviceSecure) "Keep auto-lock timeout short." else "Enable a PIN/password/biometric lock in Security Settings.",
        )

        // 2. USB Debugging / ADB
        val adbEnabled = try {
            Settings.Global.getInt(context.contentResolver, Settings.Global.ADB_ENABLED, 0) == 1
        } catch (_: Exception) {
            false
        }
        checks += DeviceCheck(
            id = "adb",
            title = "USB Debugging (ADB)",
            status = if (adbEnabled) "WARN" else "PASS",
            detail = if (adbEnabled) "ADB debugging is currently enabled (expected on emulators/dev phones)." else "USB debugging is turned off.",
            remediation = if (adbEnabled) "Disable USB debugging on personal daily-driver devices." else "Keep disabled unless actively developing.",
        )

        // 3. Developer Options
        val devEnabled = try {
            Settings.Global.getInt(context.contentResolver, Settings.Global.DEVELOPMENT_SETTINGS_ENABLED, 0) == 1
        } catch (_: Exception) {
            false
        }
        checks += DeviceCheck(
            id = "dev_options",
            title = "Developer Options",
            status = if (devEnabled) "INFO" else "PASS",
            detail = if (devEnabled) "Developer Options menu is active." else "Developer Options are disabled.",
            remediation = "Turn off Developer Options when not needed.",
        )

        // 4. Root / Test-Keys Heuristic
        val suPaths = listOf("/system/bin/su", "/system/xbin/su", "/sbin/su", "/data/local/su")
        val foundSu = suPaths.any { try { File(it).exists() } catch (_: Exception) { false } }
        val testKeys = Build.TAGS?.contains("test-keys") == true
        checks += DeviceCheck(
            id = "root_check",
            title = "OS Integrity (Root / Test-Keys)",
            status = if (foundSu) "CRITICAL" else if (testKeys) "WARN" else "PASS",
            detail = when {
                foundSu -> "Potential 'su' binary detected in system paths."
                testKeys -> "Build signed with test-keys (common on emulators/custom ROMs)."
                else -> "Release-signed OS build with no standard 'su' binary found."
            },
            remediation = if (foundSu || testKeys) "Verify OS firmware integrity and avoid banking on rooted builds." else "Keep OS updates current.",
        )

        // 5. Unknown App Installs
        val unknownInstalls = try {
            if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.O) context.packageManager.canRequestPackageInstalls() else false
        } catch (_: Exception) {
            false
        }
        checks += DeviceCheck(
            id = "unknown_sources",
            title = "Sideloading Permission",
            status = if (unknownInstalls) "WARN" else "PASS",
            detail = if (unknownInstalls) "This app is permitted to install unknown APKs." else "Unknown-source APK installs are blocked for this app.",
            remediation = "Restrict 'Install unknown apps' to trusted stores only.",
        )

        // 6. Active Network & VPN
        val (transport, vpnActive, validated) = inspectNetwork(context)
        checks += DeviceCheck(
            id = "network_vpn",
            title = "Active Network & VPN",
            status = if (vpnActive) "PASS" else if (transport == "Wi-Fi") "INFO" else "PASS",
            detail = "Transport: $transport · VPN: ${if (vpnActive) "Active" else "Off"} · Validated: ${if (validated) "Yes" else "No"}",
            remediation = if (!vpnActive && transport == "Wi-Fi") "Use a trusted VPN on public or unfamiliar Wi-Fi networks." else "Network transport looks normal.",
        )

        // 7. Accessibility Services Audit (read-only!)
        val a11yServices = inspectEnabledAccessibilityServices(context)
        checks += DeviceCheck(
            id = "accessibility_audit",
            title = "Accessibility Access Audit",
            status = if (a11yServices.isEmpty()) "PASS" else "WARN",
            detail = if (a11yServices.isEmpty()) "No third-party Accessibility services are currently enabled." else "${a11yServices.size} active Accessibility service(s) can observe screen content.",
            remediation = if (a11yServices.isEmpty()) "No risky accessibility abuse detected." else "Review enabled services and revoke any app you do not strictly need.",
        )

        // 8. Usage Access Check for Real App Activity Monitoring
        val usageGranted = hasUsageAccess(context)
        checks += DeviceCheck(
            id = "usage_access",
            title = "App Activity Monitor (Usage Access)",
            status = if (usageGranted) "PASS" else "INFO",
            detail = if (usageGranted) "Official Usage Access granted — real 24h foreground app activity active." else "Grant Usage Access to analyze real foreground app activity without screen-scraping.",
            remediation = if (usageGranted) "Live app activity monitoring is running." else "Tap 'Grant Usage Access' below to enable real activity analysis.",
        )

        val activeA11yPkgs = a11yServices.map { it.packageName }.toSet()
        val (appsAudited, socialExposure, totalVisible) = auditAllVisibleApps(context, activeA11yPkgs)
        val usageRecords = if (usageGranted) readRecentAppActivity(context) else emptyList()

        // Weighted live posture score
        var score = 100
        checks.forEach { c ->
            when (c.status) {
                "CRITICAL" -> score -= 22
                "WARN" -> score -= 10
                "INFO" -> score -= 3
            }
        }
        val criticalApps = appsAudited.count { it.riskLevel == "CRITICAL" }
        score -= (criticalApps * 8).coerceAtMost(24)
        score = score.coerceIn(10, 100)

        return LiveDeviceSnapshot(
            postureScore = score,
            osSummary = "Android ${Build.VERSION.RELEASE} (API ${Build.VERSION.SDK_INT}) · ${Build.MANUFACTURER} ${Build.MODEL}",
            securityPatch = if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.M) Build.VERSION.SECURITY_PATCH else "Unknown",
            networkTransport = transport,
            vpnActive = vpnActive,
            usageAccessGranted = usageGranted,
            checks = checks,
            enabledAccessibilityServices = a11yServices,
            installedAppsAudited = appsAudited,
            socialAppsExposure = socialExposure,
            totalVisibleAppsCount = totalVisible,
            recentAppActivity = usageRecords,
        )
    }

    private fun inspectNetwork(context: Context): Triple<String, Boolean, Boolean> {
        return try {
            val cm = context.getSystemService(Context.CONNECTIVITY_SERVICE) as? ConnectivityManager
                ?: return Triple("Offline", false, false)
            val active = cm.activeNetwork ?: return Triple("Offline", false, false)
            val caps = cm.getNetworkCapabilities(active) ?: return Triple("Unknown", false, false)
            val vpn = caps.hasTransport(NetworkCapabilities.TRANSPORT_VPN)
            val validated = caps.hasCapability(NetworkCapabilities.NET_CAPABILITY_VALIDATED)
            val transport = when {
                caps.hasTransport(NetworkCapabilities.TRANSPORT_WIFI) -> "Wi-Fi"
                caps.hasTransport(NetworkCapabilities.TRANSPORT_CELLULAR) -> "Cellular"
                caps.hasTransport(NetworkCapabilities.TRANSPORT_ETHERNET) -> "Ethernet"
                vpn -> "VPN Tunnel"
                else -> "Other"
            }
            Triple(transport, vpn, validated)
        } catch (_: Exception) {
            Triple("Unknown", false, false)
        }
    }

    private fun inspectEnabledAccessibilityServices(context: Context): List<AccessibilityAuditItem> {
        return try {
            val am = context.getSystemService(Context.ACCESSIBILITY_SERVICE) as? AccessibilityManager
                ?: return emptyList()
            val list = am.getEnabledAccessibilityServiceList(AccessibilityServiceInfo.FEEDBACK_ALL_MASK)
            val pm = context.packageManager
            list.map { info ->
                val svcInfo = info.resolveInfo?.serviceInfo
                val pkg = svcInfo?.packageName ?: info.id.substringBefore("/")
                val label = try {
                    info.resolveInfo?.loadLabel(pm)?.toString() ?: pkg
                } catch (_: Exception) {
                    pkg
                }
                val caps = buildList {
                    if (info.capabilities and AccessibilityServiceInfo.CAPABILITY_CAN_RETRIEVE_WINDOW_CONTENT != 0) add("Read Screen")
                    if (info.capabilities and AccessibilityServiceInfo.CAPABILITY_CAN_PERFORM_GESTURES != 0) add("Gestures")
                    if (info.capabilities and AccessibilityServiceInfo.CAPABILITY_CAN_REQUEST_FILTER_KEY_EVENTS != 0) add("Key Events")
                }.joinToString(", ").ifEmpty { "Basic" }
                AccessibilityAuditItem(
                    label = label,
                    packageName = pkg,
                    serviceId = info.id,
                    capabilities = caps,
                )
            }
        } catch (_: Exception) {
            emptyList()
        }
    }

    private val socialAndMailPackages = setOf(
        "com.whatsapp",
        "com.whatsapp.w4b",
        "com.instagram.android",
        "org.telegram.messenger",
        "com.google.android.gm",
        "com.microsoft.office.outlook",
    )

    private val trustedStoreInstallers = setOf(
        "com.android.vending",
        "com.sec.android.app.samsungapps",
        "com.amazon.venezia",
        "com.google.android.packageinstaller",
    )

    @Suppress("DEPRECATION")
    private fun auditAllVisibleApps(
        context: Context,
        activeA11yPackages: Set<String>,
    ): Triple<List<PrivacyEntity>, List<PrivacyEntity>, Int> {
        return try {
            val pm = context.packageManager
            val discovered = mutableSetOf<String>()
            val intents = listOf(
                Intent(Intent.ACTION_MAIN).addCategory(Intent.CATEGORY_LAUNCHER),
                Intent(Intent.ACTION_VIEW, android.net.Uri.parse("https://example.com")),
                Intent(Intent.ACTION_SENDTO, android.net.Uri.parse("mailto:test@example.com")),
                Intent(Intent.ACTION_SEND).setType("text/plain"),
            )
            intents.forEach { intent ->
                try {
                    pm.queryIntentActivities(intent, 0).forEach { ri ->
                        ri.activityInfo?.packageName?.let { discovered += it }
                    }
                } catch (_: Exception) {
                    // Continue across intent queries
                }
            }
            discovered.addAll(socialAndMailPackages)
            discovered.addAll(activeA11yPackages)
            discovered.remove(context.packageName)

            val allAudited = mutableListOf<PrivacyEntity>()
            val socialList = mutableListOf<PrivacyEntity>()
            var visibleCount = 0

            val sensitiveBackgroundPerms = setOf(
                "READ_SMS", "RECEIVE_SMS", "SEND_SMS", "READ_CALL_LOG",
                "BIND_ACCESSIBILITY_SERVICE", "SYSTEM_ALERT_WINDOW",
                "ACCESS_BACKGROUND_LOCATION", "RECORD_AUDIO",
                "REQUEST_INSTALL_PACKAGES", "BIND_DEVICE_ADMIN",
            )

            for (pkg in discovered) {
                val pkgInfo = try {
                    pm.getPackageInfo(pkg, PackageManager.GET_PERMISSIONS)
                } catch (_: Exception) {
                    continue
                }
                visibleCount++
                val appInfo = pkgInfo.applicationInfo ?: continue
                val appLabel = try { pm.getApplicationLabel(appInfo).toString() } catch (_: Exception) { pkg }
                val reqPerms = pkgInfo.requestedPermissions?.toList().orEmpty()
                val shortPerms = reqPerms.map { it.substringAfterLast(".").uppercase() }.distinct()
                val dangerous = shortPerms.filter {
                    it in setOf(
                        "READ_SMS", "RECEIVE_SMS", "SEND_SMS", "READ_CALL_LOG",
                        "ACCESS_BACKGROUND_LOCATION", "ACCESS_FINE_LOCATION",
                        "RECORD_AUDIO", "CAMERA", "READ_CONTACTS",
                        "SYSTEM_ALERT_WINDOW", "BIND_ACCESSIBILITY_SERVICE",
                        "REQUEST_INSTALL_PACKAGES", "BIND_DEVICE_ADMIN",
                        "QUERY_ALL_PACKAGES", "READ_MEDIA_IMAGES",
                    )
                }

                val isSystem = (appInfo.flags and ApplicationInfo.FLAG_SYSTEM) != 0
                val isDebuggable = (appInfo.flags and ApplicationInfo.FLAG_DEBUGGABLE) != 0
                val targetSdk = appInfo.targetSdkVersion
                val installerPkg = try {
                    if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.R) {
                        pm.getInstallSourceInfo(pkg).installingPackageName
                    } else {
                        pm.getInstallerPackageName(pkg)
                    }
                } catch (_: Exception) {
                    null
                }
                val isSideloaded = !isSystem && (installerPkg == null || installerPkg !in trustedStoreInstallers)
                val isSocialMail = pkg in socialAndMailPackages
                val hasInternet = shortPerms.contains("INTERNET")
                val hasBoot = shortPerms.contains("RECEIVE_BOOT_COMPLETED")
                val isActiveA11y = !isSystem && pkg in activeA11yPackages

                val tags = mutableListOf<String>()
                if (isSocialMail) tags += "Social/Mail"
                else if (isSystem) tags += "System"
                else tags += "Installed"
                if (isSideloaded) tags += "Sideloaded"
                if (isDebuggable && !isSystem) tags += "Debuggable"
                if (isActiveA11y) tags += "Active A11y"

                // Detect malicious behavior / background data-stealing indicators
                val criticalReasons = mutableListOf<String>()
                if (isActiveA11y) {
                    criticalReasons += "Active third-party Accessibility service can observe screen content"
                }
                if (shortPerms.contains("BIND_ACCESSIBILITY_SERVICE") && (shortPerms.contains("SYSTEM_ALERT_WINDOW") || hasInternet)) {
                    criticalReasons += "Accessibility + Overlay/Internet (banking trojan or screen-hijack pattern)"
                }
                if ((shortPerms.contains("READ_SMS") || shortPerms.contains("RECEIVE_SMS")) && hasInternet && !isSystem) {
                    criticalReasons += "SMS/OTP access with Internet (background data-stealing pattern)"
                }
                if (shortPerms.contains("READ_CALL_LOG") && (hasInternet || shortPerms.contains("READ_CONTACTS")) && !isSystem) {
                    criticalReasons += "Call-log access with Internet/Contacts (harvesting pattern)"
                }
                if (shortPerms.contains("RECORD_AUDIO") && (shortPerms.contains("ACCESS_BACKGROUND_LOCATION") || (hasBoot && !isSystem && hasInternet && isSideloaded))) {
                    criticalReasons += "Background microphone/location tracking (stalkerware indicator)"
                }
                if (shortPerms.contains("CAMERA") && shortPerms.contains("ACCESS_BACKGROUND_LOCATION") && hasInternet && !isSystem) {
                    criticalReasons += "Camera + Background Location + Internet (surveillance indicator)"
                }
                if (shortPerms.contains("REQUEST_INSTALL_PACKAGES") && (shortPerms.contains("SYSTEM_ALERT_WINDOW") || shortPerms.contains("BIND_ACCESSIBILITY_SERVICE"))) {
                    criticalReasons += "Can install APKs + draw overlays/control screen (dropper pattern)"
                }
                if (shortPerms.contains("BIND_DEVICE_ADMIN") && !isSystem && (isSideloaded || hasInternet)) {
                    criticalReasons += "Device Admin persistence on non-system app"
                }
                val heldSensitiveBg = dangerous.filter { it in sensitiveBackgroundPerms }
                if (isSideloaded && heldSensitiveBg.isNotEmpty()) {
                    criticalReasons += "Sideloaded (${installerPkg ?: "unknown installer"}) with sensitive access: ${heldSensitiveBg.take(3).joinToString(", ")}"
                }
                if (isDebuggable && !isSystem && hasInternet && dangerous.isNotEmpty()) {
                    criticalReasons += "Non-system debuggable app with Internet & sensitive permissions"
                }

                val isCritical = criticalReasons.isNotEmpty()
                val level = if (isCritical) "CRITICAL" else "NORMAL"
                val score = if (isCritical) (72 + (criticalReasons.size * 7)).coerceAtMost(100) else 0
                val summary = if (isCritical) {
                    "Flagged for malicious/background data-stealing risk: ${criticalReasons.joinToString(" • ")}"
                } else {
                    if (targetSdk in 1..28) "Normal — no malicious or background data-stealing pattern detected (note: targets older API $targetSdk)."
                    else "Normal — no malicious or background data-stealing behavior detected."
                }

                val entity = PrivacyEntity(
                    appName = appLabel,
                    category = tags.joinToString(" · "),
                    permissions = dangerous.joinToString(", ").ifEmpty { "Standard permissions only" },
                    riskScore = score,
                    riskLevel = level,
                    recommendation = summary,
                )
                allAudited += entity
                if (isSocialMail) socialList += entity
            }

            Triple(
                allAudited.sortedWith(compareByDescending<PrivacyEntity> { it.riskLevel == "CRITICAL" }.thenByDescending { it.riskScore }.thenBy { it.appName.lowercase() }).take(40),
                socialList.sortedByDescending { it.riskLevel == "CRITICAL" },
                visibleCount,
            )
        } catch (_: Exception) {
            Triple(emptyList(), emptyList(), 0)
        }
    }

    private fun readRecentAppActivity(context: Context): List<AppUsageRecord> {
        return try {
            val usm = context.getSystemService(Context.USAGE_STATS_SERVICE) as? UsageStatsManager
                ?: return emptyList()
            val end = System.currentTimeMillis()
            val start = end - 24L * 60L * 60L * 1000L
            val stats = usm.queryUsageStats(UsageStatsManager.INTERVAL_DAILY, start, end).orEmpty()
            val pm = context.packageManager
            stats
                .filter { it.totalTimeInForeground > 15_000L }
                .groupBy { it.packageName }
                .map { (pkg, entries) ->
                    val totalMs = entries.sumOf { it.totalTimeInForeground }
                    val lastUsed = entries.maxOf { it.lastTimeUsed }
                    val appInfo = try { pm.getApplicationInfo(pkg, 0) } catch (_: Exception) { null }
                    val label = appInfo?.let { pm.getApplicationLabel(it).toString() } ?: pkg
                    val isSys = ((appInfo?.flags ?: 0) and ApplicationInfo.FLAG_SYSTEM) != 0
                    AppUsageRecord(
                        packageName = pkg,
                        appLabel = label,
                        foregroundMinutes = (totalMs / 60_000L).coerceAtLeast(1L),
                        lastUsedMs = lastUsed,
                        isSystemApp = isSys,
                    )
                }
                .sortedByDescending { it.lastUsedMs }
                .take(20)
        } catch (_: Exception) {
            emptyList()
        }
    }
}
