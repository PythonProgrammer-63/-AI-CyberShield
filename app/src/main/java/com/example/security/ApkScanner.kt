package com.example.security

import android.content.ClipData
import android.content.Context
import android.content.Intent
import android.content.pm.ApplicationInfo
import android.content.pm.PackageManager
import android.net.Uri
import android.os.Build
import android.provider.DocumentsContract
import android.provider.OpenableColumns
import android.provider.Settings
import androidx.core.content.FileProvider
import com.example.data.ApkScanEntity
import java.io.File
import java.io.FileOutputStream
import java.security.MessageDigest
import java.util.zip.ZipFile
import kotlin.math.min

data class ApkScanReport(
    val entity: ApkScanEntity,
    val criticalPermissions: List<String>,
    val allPermissionsCount: Int,
    val stagedFilePath: String?,
    val isValidPackage: Boolean = true,
    val parseError: String? = null,
    val sourceUri: String? = null,
)

enum class InstallLaunchResult {
    LAUNCHED,
    NEEDS_INSTALL_PERMISSION,
    INVALID_APK,
    FAILED,
}

data class InstallLaunchOutcome(
    val result: InstallLaunchResult,
    val message: String,
)

/**
 * Inspects APK files selected individually, opened/shared via intents, or batch-discovered
 * inside a user-selected device folder (e.g. Downloads) via Storage Access Framework.
 *
 * Uses FileProvider with explicit ClipData & URI read permission grants for reliable
 * handoff to Android's official Package Installer across API 24–37.
 */
object ApkScanner {
    private const val MAX_APK_BYTES = 250L * 1024L * 1024L
    private const val MAX_ZIP_ENTRIES = 12_000
    private const val STAGING_DIR = "pending_apks"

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

    fun scanApkUri(context: Context, uri: Uri, keepStaged: Boolean = true): Result<ApkScanReport> {
        val fileName = queryDisplayName(context, uri) ?: "selected.apk"
        val stageDir = File(context.cacheDir, STAGING_DIR).apply {
            if (keepStaged && exists()) {
                // Remove old staged files so cache stays tidy
                listFiles()?.forEach { runCatching { it.delete() } }
            }
            mkdirs()
        }
        val safeName = fileName.replace(Regex("[^a-zA-Z0-9._-]"), "_").let {
            if (it.lowercase().endsWith(".apk")) it else "${it}.apk"
        }.take(60)
        val stagedFile = File(stageDir, "staged_${System.currentTimeMillis()}_$safeName")
        return try {
            val digest = MessageDigest.getInstance("SHA-256")
            var totalBytes = 0L
            context.contentResolver.openInputStream(uri)?.use { input ->
                FileOutputStream(stagedFile).use { output ->
                    val buffer = ByteArray(16 * 1024)
                    while (true) {
                        val read = input.read(buffer)
                        if (read <= 0) break
                        totalBytes += read
                        if (totalBytes > MAX_APK_BYTES) {
                            clearStagedApk(stagedFile.absolutePath)
                            return Result.failure(IllegalArgumentException("APK exceeds 250 MB safety scan limit."))
                        }
                        digest.update(buffer, 0, read)
                        output.write(buffer, 0, read)
                    }
                }
            } ?: run {
                clearStagedApk(stagedFile.absolutePath)
                return Result.failure(IllegalStateException("Unable to open the selected APK file."))
            }

            if (totalBytes < 100L) {
                clearStagedApk(stagedFile.absolutePath)
                return Result.failure(IllegalArgumentException("File is too small to be a valid APK package."))
            }

            val sha256 = digest.digest().joinToString("") { "%02x".format(it) }
            val report = analyzeStagedApk(
                context = context,
                apkFile = stagedFile,
                fileName = fileName,
                sha256 = sha256,
                keepStaged = keepStaged,
                sourceUri = uri.toString(),
            )
            if (!keepStaged) clearStagedApk(stagedFile.absolutePath)
            Result.success(report)
        } catch (e: Exception) {
            clearStagedApk(stagedFile.absolutePath)
            Result.failure(e)
        }
    }

    /**
     * Walks a user-granted SAF folder (e.g. Downloads) without requiring broad storage
     * permissions and scans all discovered `.apk` files (up to maxCount).
     */
    fun scanApksInFolderTree(
        context: Context,
        treeUri: Uri,
        maxCount: Int = 25,
    ): List<ApkScanReport> {
        val foundUris = mutableListOf<Pair<Uri, String>>()
        val rootDocId = try {
            DocumentsContract.getTreeDocumentId(treeUri)
        } catch (_: Exception) {
            return emptyList()
        }
        val queue = ArrayDeque<Pair<String, Int>>()
        queue.add(rootDocId to 0)
        val visited = mutableSetOf<String>()

        while (queue.isNotEmpty() && foundUris.size < maxCount) {
            val (docId, depth) = queue.removeFirst()
            if (!visited.add(docId) || depth > 3) continue
            val childrenUri = try {
                DocumentsContract.buildChildDocumentsUriUsingTree(treeUri, docId)
            } catch (_: Exception) {
                continue
            }
            val projection = arrayOf(
                DocumentsContract.Document.COLUMN_DOCUMENT_ID,
                DocumentsContract.Document.COLUMN_DISPLAY_NAME,
                DocumentsContract.Document.COLUMN_MIME_TYPE,
            )
            try {
                context.contentResolver.query(childrenUri, projection, null, null, null)?.use { c ->
                    val idIdx = c.getColumnIndexOrThrow(DocumentsContract.Document.COLUMN_DOCUMENT_ID)
                    val nameIdx = c.getColumnIndexOrThrow(DocumentsContract.Document.COLUMN_DISPLAY_NAME)
                    val mimeIdx = c.getColumnIndexOrThrow(DocumentsContract.Document.COLUMN_MIME_TYPE)
                    while (c.moveToNext() && foundUris.size < maxCount) {
                        val childId = c.getString(idIdx) ?: continue
                        val childName = c.getString(nameIdx) ?: ""
                        val mime = c.getString(mimeIdx) ?: ""
                        if (mime == DocumentsContract.Document.MIME_TYPE_DIR) {
                            queue.add(childId to (depth + 1))
                        } else if (
                            mime.equals("application/vnd.android.package-archive", ignoreCase = true) ||
                            childName.lowercase().endsWith(".apk")
                        ) {
                            val docUri = DocumentsContract.buildDocumentUriUsingTree(treeUri, childId)
                            foundUris += docUri to childName
                        }
                    }
                }
            } catch (_: Exception) {
                // Skip unreadable directory
            }
        }

        return foundUris.mapNotNull { (docUri, _) ->
            scanApkUri(context, docUri, keepStaged = false).getOrNull()
        }.sortedByDescending { it.entity.riskScore }
    }

    fun clearStagedApk(path: String?) {
        if (path.isNullOrBlank()) return
        try {
            val file = File(path)
            if (file.exists()) file.delete()
        } catch (_: Exception) {
            // Best-effort cleanup
        }
    }

    fun launchPackageInstaller(context: Context, report: ApkScanReport): InstallLaunchOutcome {
        if (!report.isValidPackage) {
            return InstallLaunchOutcome(
                InstallLaunchResult.INVALID_APK,
                report.parseError ?: "This file is not a valid, signed Android APK package and cannot be installed.",
            )
        }
        val stagedPath = report.stagedFilePath
        if (stagedPath.isNullOrBlank()) {
            return InstallLaunchOutcome(
                InstallLaunchResult.FAILED,
                "Staged APK copy is missing. Please re-open or re-select the APK file.",
            )
        }
        val apkFile = File(stagedPath)
        if (!apkFile.exists() || apkFile.length() < 100L) {
            return InstallLaunchOutcome(
                InstallLaunchResult.FAILED,
                "Staged APK file could not be read. Please re-select it and try again.",
            )
        }

        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.O && !context.packageManager.canRequestPackageInstalls()) {
            return InstallLaunchOutcome(
                InstallLaunchResult.NEEDS_INSTALL_PERMISSION,
                "Please enable 'Install unknown apps' for AI CyberShield, then tap Install again.",
            )
        }

        val contentUri = try {
            FileProvider.getUriForFile(
                context,
                "${context.packageName}.fileprovider",
                apkFile,
            )
        } catch (e: Exception) {
            return InstallLaunchOutcome(
                InstallLaunchResult.FAILED,
                "FileProvider failed: ${e.message ?: "check app storage configuration"}.",
            )
        }

        // Primary handoff: official ACTION_VIEW with explicit ClipData & URI grants
        val viewIntent = Intent(Intent.ACTION_VIEW).apply {
            setDataAndType(contentUri, "application/vnd.android.package-archive")
            clipData = ClipData.newRawUri("APK", contentUri)
            addFlags(Intent.FLAG_GRANT_READ_URI_PERMISSION or Intent.FLAG_ACTIVITY_NEW_TASK)
        }
        val pm = context.packageManager
        val handlers = pm.queryIntentActivities(viewIntent, PackageManager.MATCH_DEFAULT_ONLY)
        handlers.forEach { ri ->
            try {
                context.grantUriPermission(
                    ri.activityInfo.packageName,
                    contentUri,
                    Intent.FLAG_GRANT_READ_URI_PERMISSION,
                )
            } catch (_: Exception) {
                // Best-effort explicit grant
            }
        }
        try {
            if (handlers.isNotEmpty()) {
                context.startActivity(viewIntent)
                return InstallLaunchOutcome(
                    InstallLaunchResult.LAUNCHED,
                    "Opened Android Package Installer for ${report.entity.fileName}.",
                )
            }
        } catch (_: Exception) {
            // Fall through to ACTION_INSTALL_PACKAGE fallback
        }

        // Fallback handoff: ACTION_INSTALL_PACKAGE
        @Suppress("DEPRECATION")
        val fallbackIntent = Intent(Intent.ACTION_INSTALL_PACKAGE).apply {
            data = contentUri
            clipData = ClipData.newRawUri("APK", contentUri)
            putExtra(Intent.EXTRA_NOT_UNKNOWN_SOURCE, true)
            addFlags(Intent.FLAG_GRANT_READ_URI_PERMISSION or Intent.FLAG_ACTIVITY_NEW_TASK)
        }
        return try {
            val fbHandlers = pm.queryIntentActivities(fallbackIntent, PackageManager.MATCH_DEFAULT_ONLY)
            fbHandlers.forEach { ri ->
                runCatching {
                    context.grantUriPermission(
                        ri.activityInfo.packageName,
                        contentUri,
                        Intent.FLAG_GRANT_READ_URI_PERMISSION,
                    )
                }
            }
            context.startActivity(fallbackIntent)
            InstallLaunchOutcome(
                InstallLaunchResult.LAUNCHED,
                "Opened Android Package Installer for ${report.entity.fileName}.",
            )
        } catch (e: Exception) {
            InstallLaunchOutcome(
                InstallLaunchResult.FAILED,
                "No Package Installer accepted this APK (${e.javaClass.simpleName}: ${e.message ?: "check APK validity"}).",
            )
        }
    }

    fun openUnknownAppSourcesSettings(context: Context) {
        val intent = if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.O) {
            Intent(Settings.ACTION_MANAGE_UNKNOWN_APP_SOURCES).apply {
                data = Uri.parse("package:${context.packageName}")
                addFlags(Intent.FLAG_ACTIVITY_NEW_TASK)
            }
        } else {
            Intent(Settings.ACTION_SECURITY_SETTINGS).addFlags(Intent.FLAG_ACTIVITY_NEW_TASK)
        }
        try {
            context.startActivity(intent)
        } catch (_: Exception) {
            context.startActivity(Intent(Settings.ACTION_SETTINGS).addFlags(Intent.FLAG_ACTIVITY_NEW_TASK))
        }
    }

    @Suppress("DEPRECATION")
    private fun analyzeStagedApk(
        context: Context,
        apkFile: File,
        fileName: String,
        sha256: String,
        keepStaged: Boolean,
        sourceUri: String?,
    ): ApkScanReport {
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
        var parseError: String? = null

        if (pkgInfo == null) {
            riskScore += 55
            parseError = "Android could not parse APK manifest metadata — file may be corrupted, incomplete, or not a valid APK."
            findings += parseError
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

        val hasCert = if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.P) {
            val sInfo = pkgInfo?.signingInfo
            val certs = sInfo?.apkContentsSigners ?: sInfo?.signingCertificateHistory
            !certs.isNullOrEmpty()
        } else {
            !pkgInfo?.signatures.isNullOrEmpty()
        }
        if (pkgInfo != null && !hasCert) {
            riskScore += 35
            parseError = "No valid APK signing certificate found — Android Package Installer will reject it."
            findings += parseError
        }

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
            findings += "Critical permissions: ${flaggedPerms.take(8).joinToString(", ")}."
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
                parseError = "Missing AndroidManifest.xml inside archive."
                findings += parseError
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
            parseError = "Unable to inspect APK ZIP structure cleanly — archive may be corrupted."
            findings += parseError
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

        val entity = ApkScanEntity(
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
        return ApkScanReport(
            entity = entity,
            criticalPermissions = flaggedPerms,
            allPermissionsCount = perms.size,
            stagedFilePath = if (keepStaged) apkFile.absolutePath else null,
            isValidPackage = pkgInfo != null && hasManifest && hasCert,
            parseError = parseError,
            sourceUri = sourceUri,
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
