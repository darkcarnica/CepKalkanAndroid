package com.example.cepkalkan

import android.content.pm.ApplicationInfo
import android.content.pm.PackageInfo
import android.content.pm.PackageManager
import android.os.Build
import java.security.MessageDigest
import java.util.Locale

/**
 * Skips factory-installed packages and applications installed by the two
 * explicitly trusted stores requested for Çeri. Other user-installed apps,
 * including sideloaded apps and apps with unknown provenance, remain scannable.
 */
internal object AppPackageOriginPolicy {
    private val trustedStoreInstallers = setOf(
        "com.android.vending",                 // Google Play Store
        "com.sec.android.app.samsungapps"      // Samsung Galaxy Store
    )

    const val SAMSUNG_UPDATE_CENTER_PACKAGE = "com.samsung.android.app.updatecenter"

    // Samsung Electronics signing certificate used by the Samsung apps in the
    // device report and independently cross-checked against Samsung-signed APK
    // certificate records. Unknown/rotated certificates fail closed.
    private const val SAMSUNG_SIGNER_SHA256 =
        "34DF0E7A9F1CF1892E45C056B4973CD81CCF148A4050D11AEA4AC5A65F900A42"

    fun isPreinstalledSystemApp(applicationFlags: Int): Boolean {
        val systemFlags = ApplicationInfo.FLAG_SYSTEM or ApplicationInfo.FLAG_UPDATED_SYSTEM_APP
        return applicationFlags and systemFlags != 0
    }

    fun isTrustedStoreInstaller(packageName: String?): Boolean =
        packageName != null && packageName in trustedStoreInstallers

    /**
     * Recognizes Samsung first-party apps updated by Samsung's preinstalled
     * Update Center only when both the updated APK and installer carry the
     * pinned Samsung signing certificate. A package name or installer name
     * alone is never sufficient to skip an audit.
     */
    fun isTrustedSamsungUpdate(
        targetPackageName: String?,
        installerPackageName: String?,
        targetSignerSha256: String?,
        installerSignerSha256: String?
    ): Boolean {
        if (targetPackageName.isNullOrBlank() ||
            !targetPackageName.startsWith("com.samsung.") ||
            installerPackageName != SAMSUNG_UPDATE_CENTER_PACKAGE
        ) {
            return false
        }
        return hasPinnedSamsungSigner(targetSignerSha256) &&
            hasPinnedSamsungSigner(installerSignerSha256)
    }

    private fun hasPinnedSamsungSigner(value: String?): Boolean =
        value.orEmpty().split(',').any { fingerprint ->
            fingerprint.filter { it.isLetterOrDigit() }.uppercase(Locale.ROOT) ==
                SAMSUNG_SIGNER_SHA256
        }

    fun isTrustedSamsungUpdate(
        packageManager: PackageManager,
        targetPackageName: String,
        installerPackageName: String?
    ): Boolean {
        if (installerPackageName != SAMSUNG_UPDATE_CENTER_PACKAGE) return false
        val targetSigner = signerFingerprints(packageManager, targetPackageName)
        val installerSigner = signerFingerprints(packageManager, installerPackageName)
        return isTrustedSamsungUpdate(
            targetPackageName = targetPackageName,
            installerPackageName = installerPackageName,
            targetSignerSha256 = targetSigner,
            installerSignerSha256 = installerSigner
        )
    }

    @Suppress("DEPRECATION")
    private fun signerFingerprints(packageManager: PackageManager, packageName: String): String? =
        runCatching {
            val flags = if (Build.VERSION.SDK_INT >= 28) {
                PackageManager.GET_SIGNING_CERTIFICATES
            } else {
                PackageManager.GET_SIGNATURES
            }
            val info = if (Build.VERSION.SDK_INT >= 33) {
                packageManager.getPackageInfo(
                    packageName,
                    PackageManager.PackageInfoFlags.of(flags.toLong())
                )
            } else {
                packageManager.getPackageInfo(packageName, flags)
            }
            signerFingerprints(info)
        }.getOrNull()

    @Suppress("DEPRECATION")
    private fun signerFingerprints(info: PackageInfo): String? {
        val signers = if (Build.VERSION.SDK_INT >= 28) {
            info.signingInfo?.apkContentsSigners?.toList()
        } else {
            info.signatures?.toList()
        }
        val fingerprints = signers.orEmpty().mapNotNull { signature ->
            runCatching {
                MessageDigest.getInstance("SHA-256")
                    .digest(signature.toByteArray())
                    .joinToString("") { byte -> "%02X".format(byte) }
            }.getOrNull()
        }.distinct().sorted()
        return fingerprints.takeIf { it.isNotEmpty() }?.joinToString(", ")
    }

    fun shouldSkipInstalledPackage(
        applicationFlags: Int,
        installingPackageName: String? = null
    ): Boolean =
        isPreinstalledSystemApp(applicationFlags) ||
            isTrustedStoreInstaller(installingPackageName)

    fun shouldSkipInstalledPackage(
        applicationInfo: ApplicationInfo,
        packageManager: PackageManager
    ): Boolean {
        if (isPreinstalledSystemApp(applicationInfo.flags)) return true
        val installer = installSource(packageManager, applicationInfo.packageName)
        return shouldSkipInstalledPackage(applicationInfo.flags, installer)
    }

    fun installSource(packageManager: PackageManager, packageName: String): String? {
        if (Build.VERSION.SDK_INT >= 30) {
            return runCatching {
                packageManager.getInstallSourceInfo(packageName).installingPackageName
            }.getOrNull()
        }
        @Suppress("DEPRECATION")
        return runCatching {
            packageManager.getInstallerPackageName(packageName)
        }.getOrNull()
    }
}
