package com.example.security

import android.content.Context
import android.content.pm.ApplicationInfo
import android.content.pm.PackageManager
import android.net.Uri
import android.os.Build
import android.provider.OpenableColumns
import com.example.data.ApkScanEntity
import java.io.File
import java.io.FileOutputStream
import java.security.MessageDigest
import java.util.zip.ZipFile
import kotlin.math.min

/**
 * Inspects an APK file selected via Android's Storage Access Framework or shared
 * via ACTION_VIEW / ACTION_SEND BEFORE installation.
 *
 * Uses safe streaming into cacheDir (deleted immediately in finally) and reads
 * ZIP central directory metadata only — never extracts untrusted entries to disk.
 */
object ApkScanner {
    private const val MAX_APK_BYTES = 250L * 1024L * 1024L
    private const val MAX_ZIP_ENTRIES = 12_000

    private val highRiskPerms = mapOf(
        "BIND_ACCESSIBILITY_SERVICE" to 32,
        "READ_SMS" to 26,
        "RECEIVE_SMS" to 24,
        "SEND_SMS" to 24,
        "READ_CALL_LOG" to 22,
        "SYSTEM_ALERT_WINDOW" to 22,
        "REQUEST_INSTALL_PACKAGES" to 20,
        "ACCESS_BACKGROUND_LOCATION" to 20,
        "BIND_DEVICE_ADMIN" to 28,
        "RECORD_AUDIO" to 16,
        "CAMERA" to 12,
        "READ_CONTACTS" to 12,
        "WRITE_SETTINGS" to 14,
        "PACKAGE_USAGE_STATS" to 12,
    )

    fun scanApkUri(context: Context, uri: Uri): Result<ApkScanEntity> {
        val fileName = queryDisplayName(context, uri) ?: "selected.apk"
        val tempFile = File(context.cacheDir, "inspect_${System.currentTimeMillis()}.apk")
        return try {
            val digest = MessageDigest.getInstance("SHA-256")
            var totalBytes = 0L
            context.contentResolver.openInputStream(uri)?.use { input ->
                FileOutputStream(tempFile).use { output ->
                    val buffer = ByteArray(16 * 1024)
                    while (true) {
                        val read = input.read(buffer)
                        if (read <= 0) break
                        totalBytes += read
                        if (totalBytes > MAX_APK_BYTES) {
                            return Result.failure(IllegalArgumentException("APK exceeds 250 MB safety scan limit."))
                        }
                        digest.update(buffer, 0, read)
                        output.write(buffer, 0, read)
                    }
                }
            } ?: return Result.failure(IllegalStateException("Unable to open the selected APK file."))

            if (totalBytes < 100L) {
                return Result.failure(IllegalArgumentException("File is too small to be a valid APK package."))
            }

            val sha256 = digest.digest().joinToString("") { "%02x".format(it) }
            Result.success(analyzeTempApk(context, tempFile, fileName, sha256))
        } catch (e: Exception) {
            Result.failure(e)
        } finally {
            try {
                if (tempFile.exists()) tempFile.delete()
            } catch (_: Exception) {
                // Best-effort cleanup
            }
        }
    }

    @Suppress("DEPRECATION")
    private fun analyzeTempApk(
        context: Context,
        apkFile: File,
        fileName: String,
        sha256: String,
    ): ApkScanEntity {
        val pm = context.packageManager
        val flags = if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.P) {
            PackageManager.GET_PERMISSIONS or PackageManager.GET_SIGNING_CERTIFICATES or PackageManager.GET_META_DATA
        } else {
            PackageManager.GET_PERMISSIONS or PackageManager.GET_SIGNATURES or PackageManager.GET_META_DATA
        }

        val findings = mutableListOf<String>()
        var riskScore = 0

        val pkgInfo = try {
            pm.getPackageArchiveInfo(apkFile.absolutePath, flags)
        } catch (_: Exception) {
            null
        }

        val packageName = pkgInfo?.packageName ?: "Unknown (invalid/corrupted manifest)"
        val versionName = pkgInfo?.versionName ?: "Unknown"
        val appInfo = pkgInfo?.applicationInfo?.apply {
            sourceDir = apkFile.absolutePath
            publicSourceDir = apkFile.absolutePath
        }
        val targetSdk = appInfo?.targetSdkVersion ?: 0
        val isDebuggable = ((appInfo?.flags ?: 0) and ApplicationInfo.FLAG_DEBUGGABLE) != 0

        if (pkgInfo == null) {
            riskScore += 55
            findings += "Android could not parse APK manifest metadata — file may be corrupted or obfuscated."
        }

        if (isDebuggable) {
            riskScore += 24
            findings += "Debuggable flag enabled (FLAG_DEBUGGABLE) — unsafe for production APKs."
        }

        if (targetSdk in 1..28) {
            riskScore += 22
            findings += "Legacy targetSdk ($targetSdk) bypasses modern Android scoped storage & privacy protections."
        } else if (targetSdk in 29..30) {
            riskScore += 8
            findings += "Older targetSdk ($targetSdk); verify app is actively maintained."
        }

        // Signing certificate inspection
        val hasCert = if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.P) {
            val sInfo = pkgInfo?.signingInfo
            val certs = sInfo?.apkContentsSigners ?: sInfo?.signingCertificateHistory
            !certs.isNullOrEmpty()
        } else {
            !pkgInfo?.signatures.isNullOrEmpty()
        }
        if (pkgInfo != null && !hasCert) {
            riskScore += 35
            findings += "No valid APK signing certificate found."
        }

        // Permission & malicious combo inspection
        val perms = pkgInfo?.requestedPermissions
            ?.map { it.substringAfterLast(".").uppercase() }
            ?.distinct()
            .orEmpty()
        val flaggedPerms = mutableListOf<String>()
        for (p in perms) {
            val w = highRiskPerms[p] ?: 0
            if (w > 0) {
                riskScore += w
                flaggedPerms += p
            }
        }
        if (flaggedPerms.isNotEmpty()) {
            findings += "Sensitive permissions: ${flaggedPerms.take(6).joinToString(", ")}."
        }
        val hasInternet = perms.contains("INTERNET")
        if ((perms.contains("READ_SMS") || perms.contains("RECEIVE_SMS")) && hasInternet) {
            riskScore += 20
            findings += "Combo risk: SMS access + Internet (OTP/message exfiltration pattern)."
        }
        if (perms.contains("BIND_ACCESSIBILITY_SERVICE") && perms.contains("SYSTEM_ALERT_WINDOW")) {
            riskScore += 28
            findings += "Combo risk: Accessibility + Overlay (banking trojan/screen-hijack pattern)."
        }
        if (perms.contains("REQUEST_INSTALL_PACKAGES") && perms.contains("SYSTEM_ALERT_WINDOW")) {
            riskScore += 20
            findings += "Combo risk: Install Packages + Overlay (dropper/deceptive install pattern)."
        }
        if (perms.contains("RECORD_AUDIO") && perms.contains("ACCESS_BACKGROUND_LOCATION")) {
            riskScore += 18
            findings += "Combo risk: Microphone + Background Location (stalkerware indicator)."
        }

        // ZIP structure inspection (no extraction)
        var dexCount = 0
        var soCount = 0
        var embeddedPayloads = 0
        var shellScripts = 0
        var hasManifest = false
        try {
            ZipFile(apkFile).use { zip ->
                val entries = zip.entries()
                var scanned = 0
                while (entries.hasMoreElements() && scanned < MAX_ZIP_ENTRIES) {
                    scanned++
                    val name = entries.nextElement().name.lowercase()
                    when {
                        name == "androidmanifest.xml" -> hasManifest = true
                        name.endsWith(".dex") -> dexCount++
                        name.endsWith(".so") -> soCount++
                        name.endsWith(".sh") -> shellScripts++
                        (name.startsWith("assets/") || name.startsWith("res/")) &&
                            (name.endsWith(".apk") || name.endsWith(".jar") || name.endsWith(".dex")) -> embeddedPayloads++
                    }
                }
            }
            if (!hasManifest) {
                riskScore += 30
                findings += "Missing AndroidManifest.xml inside archive."
            }
            if (embeddedPayloads > 0) {
                riskScore += 30
                findings += "Found $embeddedPayloads embedded .apk/.jar/.dex payload(s) inside assets/res (dropper or dynamic code loading risk)."
            }
            if (shellScripts > 0) {
                riskScore += 12
                findings += "Found $shellScripts embedded shell script(s) (.sh)."
            }
            if (dexCount > 6) {
                riskScore += 8
                findings += "Unusually high DEX count ($dexCount)."
            }
        } catch (_: Exception) {
            riskScore += 25
            findings += "Unable to inspect APK ZIP structure cleanly."
        }

        val finalScore = min(100, riskScore)
        val verdict = when {
            finalScore >= 65 -> "HIGH RISK APK — DO NOT INSTALL"
            finalScore >= 30 -> "SUSPICIOUS APK — VERIFY SOURCE"
            else -> "LOW RISK — VERIFY PUBLISHER"
        }
        val installerRisk = when {
            finalScore >= 65 -> "Critical Sideload Risk"
            finalScore >= 30 -> "Elevated Sideload Risk"
            else -> "Standard Sideload"
        }
        if (findings.isEmpty()) {
            findings += "No high-risk permission combos, embedded payloads, or debug flags detected. Still confirm the SHA-256 hash matches the official publisher."
        }

        return ApkScanEntity(
            fileName = fileName.take(120),
            packageName = packageName.take(120),
            versionName = versionName.take(40),
            sha256 = sha256,
            installerRisk = installerRisk,
            targetSdk = targetSdk,
            isDebuggable = isDebuggable,
            dexCount = dexCount,
            nativeLibsCount = soCount,
            riskScore = finalScore,
            verdict = verdict,
            findings = findings.joinToString(" • "),
        )
    }

    private fun queryDisplayName(context: Context, uri: Uri): String? {
        return try {
            context.contentResolver.query(uri, arrayOf(OpenableColumns.DISPLAY_NAME), null, null, null)?.use { c ->
                if (c.moveToFirst()) c.getString(0) else null
            } ?: uri.lastPathSegment
        } catch (_: Exception) {
            uri.lastPathSegment
        }
    }
}
