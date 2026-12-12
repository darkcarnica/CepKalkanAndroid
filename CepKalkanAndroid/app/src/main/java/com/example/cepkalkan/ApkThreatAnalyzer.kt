package com.example.cepkalkan

import android.content.Context
import android.content.pm.PackageManager
import java.io.File

enum class ApkVerdict {
    KNOWN_THREAT,
    SUSPICIOUS,
    NO_KNOWN_THREAT,
    UNVERIFIED
}

data class ApkThreatAssessment(
    val verdict: ApkVerdict,
    val packageName: String?,
    val riskScore: Int,
    val riskReasons: List<String>
)

/**
 * Static APK triage. File name/extension never creates a malware verdict.
 * A known hash match is a confirmed indicator; metadata heuristics only create
 * a suspicious result and never claim that an APK is definitely malicious.
 */
object ApkThreatAnalyzer {
    private const val GET_ARCHIVE_FLAGS =
        PackageManager.GET_PERMISSIONS or PackageManager.GET_SERVICES

    fun assess(context: Context, apk: File, sha256: String, knownHashes: Set<String>): ApkThreatAssessment {
        if (sha256 in knownHashes) {
            return ApkThreatAssessment(ApkVerdict.KNOWN_THREAT, null, 100, listOf("SHA-256 bilinen tehdit listesiyle eşleşti"))
        }

        val info = try {
            @Suppress("DEPRECATION")
            context.packageManager.getPackageArchiveInfo(apk.absolutePath, GET_ARCHIVE_FLAGS)
        } catch (_: Exception) {
            null
        } ?: return ApkThreatAssessment(
            ApkVerdict.UNVERIFIED, null, 0,
            listOf("Android paket ayrıştırıcısı APK içeriğini okuyamadı")
        )

        val permissions = info.requestedPermissions?.toSet().orEmpty()
        val accessibilityService = info.services.orEmpty().any {
            it.permission == "android.permission.BIND_ACCESSIBILITY_SERVICE"
        }
        return assessDeclaredCapabilities(info.packageName, permissions, accessibilityService)
    }

    /**
     * Pure capability assessment, separated from PackageManager so the risk
     * thresholds can be unit-tested on every CI build.
     */
    internal fun assessDeclaredCapabilities(
        packageName: String?,
        permissions: Set<String>,
        accessibilityService: Boolean
    ): ApkThreatAssessment {
        val reasons = mutableListOf<String>()
        var score = 0
        var categories = 0

        val smsPermissions = setOf(
            "android.permission.SEND_SMS",
            "android.permission.RECEIVE_SMS",
            "android.permission.READ_SMS"
        )
        if (permissions.any { it in smsPermissions }) {
            score += 3
            categories++
            reasons += "SMS gönderme/alma/okuma izni"
        }
        if ("android.permission.READ_CALL_LOG" in permissions ||
            "android.permission.WRITE_CALL_LOG" in permissions) {
            score += 2
            categories++
            reasons += "Arama kayıtlarına erişim"
        }
        if ("android.permission.REQUEST_INSTALL_PACKAGES" in permissions) {
            score += 2
            categories++
            reasons += "Başka APK yükleme isteği"
        }
        if ("android.permission.SYSTEM_ALERT_WINDOW" in permissions) {
            score += 2
            categories++
            reasons += "Diğer uygulamaların üzerine pencere açma"
        }
        if ("android.permission.READ_CONTACTS" in permissions ||
            "android.permission.WRITE_CONTACTS" in permissions) {
            score += 1
            categories++
            reasons += "Kişilere erişim"
        }
        if ("android.permission.RECORD_AUDIO" in permissions) {
            score += 1
            categories++
            reasons += "Mikrofon erişimi"
        }
        if ("android.permission.CAMERA" in permissions) {
            score += 1
            categories++
            reasons += "Kamera erişimi"
        }
        if (accessibilityService) {
            score += 3
            categories++
            reasons += "Erişilebilirlik hizmeti"
        }

        // One sensitive permission is common in legitimate apps. Require several
        // independent capabilities before flagging metadata as suspicious.
        val verdict = if (score >= 5 && categories >= 2) {
            ApkVerdict.SUSPICIOUS
        } else {
            ApkVerdict.NO_KNOWN_THREAT
        }
        return ApkThreatAssessment(verdict, packageName, score, reasons)
    }}
}
