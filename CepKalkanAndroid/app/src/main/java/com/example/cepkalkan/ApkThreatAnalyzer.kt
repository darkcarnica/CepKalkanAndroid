package com.example.cepkalkan

import android.content.Context
import android.content.pm.ApplicationInfo
import android.content.pm.PackageInfo
import android.content.pm.PackageManager
import java.io.File

internal object KnownThreatHashPolicy {
    fun matches(sha256: String, knownHashes: Set<String>): Boolean {
        // A trusted-list hit is conclusive only for a syntactically valid full SHA-256.
        if (sha256.length != 64 || sha256.any { it !in '0'..'9' && it !in 'a'..'f' && it !in 'A'..'F' }) {
            return false
        }
        return sha256.lowercase(java.util.Locale.ROOT) in knownHashes
    }
}

enum class ApkVerdict {
    KNOWN_THREAT,
    SUSPICIOUS,
    REVIEW,
    NO_KNOWN_THREAT,
    UNVERIFIED
}

data class ApkThreatAssessment(
    val verdict: ApkVerdict,
    val packageName: String?,
    val riskScore: Int,
    val riskReasons: List<String>
)

object ApkThreatAnalyzer {
    private const val GET_ARCHIVE_FLAGS =
        PackageManager.GET_PERMISSIONS or
            PackageManager.GET_SERVICES or
            PackageManager.GET_ACTIVITIES or
            PackageManager.GET_RECEIVERS or
            PackageManager.GET_PROVIDERS

    fun assess(context: Context, apk: File, sha256: String, knownHashes: Set<String>): ApkThreatAssessment {
        if (KnownThreatHashPolicy.matches(sha256, knownHashes)) {
            return ApkThreatAssessment(
                ApkVerdict.KNOWN_THREAT, null, 100,
                listOf("SHA-256 bilinen tehdit listesiyle eşleşti")
            )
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

        return assessPackageInfo(info)
    }

    internal fun assessPackageInfo(info: PackageInfo): ApkThreatAssessment {
        val appInfo = info.applicationInfo
        val permissions = info.requestedPermissions?.toSet().orEmpty()
        val accessibilityService = info.services.orEmpty().any {
            it.permission == "android.permission.BIND_ACCESSIBILITY_SERVICE"
        }
        var exportedUnprotected = 0
        info.activities.orEmpty().forEach { if (it.exported && it.permission.isNullOrBlank()) exportedUnprotected++ }
        info.services.orEmpty().forEach { if (it.exported && it.permission.isNullOrBlank()) exportedUnprotected++ }
        info.receivers.orEmpty().forEach { if (it.exported && it.permission.isNullOrBlank()) exportedUnprotected++ }
        info.providers.orEmpty().forEach {
            if (it.exported && it.readPermission.isNullOrBlank() &&
                it.writePermission.isNullOrBlank()
            ) exportedUnprotected++
        }

        return assessDeclaredCapabilities(
            packageName = info.packageName,
            permissions = permissions,
            accessibilityService = accessibilityService,
            debuggable = appInfo?.let { it.flags and ApplicationInfo.FLAG_DEBUGGABLE != 0 } ?: false,
            testOnly = appInfo?.let { it.flags and ApplicationInfo.FLAG_TEST_ONLY != 0 } ?: false,
            targetSdkVersion = appInfo?.targetSdkVersion ?: Int.MAX_VALUE,
            exportedUnprotectedComponents = exportedUnprotected
        )
    }

    internal fun assessDeclaredCapabilities(
        packageName: String?,
        permissions: Set<String>,
        accessibilityService: Boolean,
        debuggable: Boolean = false,
        testOnly: Boolean = false,
        targetSdkVersion: Int = Int.MAX_VALUE,
        exportedUnprotectedComponents: Int = 0
    ): ApkThreatAssessment {
        val assessment = AppRiskPolicy.assess(
            AppRiskSignals(
                requestedPermissions = permissions,
                hasAccessibilityService = accessibilityService,
                debuggable = debuggable,
                testOnly = testOnly,
                targetSdkVersion = targetSdkVersion,
                exportedUnprotectedComponents = exportedUnprotectedComponents
            )
        )
        val verdict = when (assessment.level) {
            AppRiskLevel.CLEAR -> ApkVerdict.NO_KNOWN_THREAT
            AppRiskLevel.REVIEW -> ApkVerdict.REVIEW
            AppRiskLevel.HIGH -> ApkVerdict.SUSPICIOUS
        }
        return ApkThreatAssessment(
            verdict = verdict,
            packageName = packageName,
            riskScore = assessment.score,
            riskReasons = assessment.reasons
        )
    }
}
