package com.example.cepkalkan

import android.content.pm.ApplicationInfo
import android.content.pm.PackageManager
import android.os.Build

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

    fun isPreinstalledSystemApp(applicationFlags: Int): Boolean {
        val systemFlags = ApplicationInfo.FLAG_SYSTEM or ApplicationInfo.FLAG_UPDATED_SYSTEM_APP
        return applicationFlags and systemFlags != 0
    }

    fun isTrustedStoreInstaller(packageName: String?): Boolean =
        packageName != null && packageName in trustedStoreInstallers

    fun shouldSkipInstalledPackage(
        applicationFlags: Int,
        installingPackageName: String? = null,
        initiatingPackageName: String? = null
    ): Boolean =
        isPreinstalledSystemApp(applicationFlags) ||
            isTrustedStoreInstaller(installingPackageName)

    fun shouldSkipInstalledPackage(
        applicationInfo: ApplicationInfo,
        packageManager: PackageManager
    ): Boolean {
        if (isPreinstalledSystemApp(applicationInfo.flags)) return true
        val (installer, initiator) = installSource(packageManager, applicationInfo.packageName)
        return shouldSkipInstalledPackage(applicationInfo.flags, installer, initiator)
    }

    fun installSource(packageManager: PackageManager, packageName: String): Pair<String?, String?> {
        if (Build.VERSION.SDK_INT >= 30) {
            return runCatching {
                val source = packageManager.getInstallSourceInfo(packageName)
                source.installingPackageName to source.initiatingPackageName
            }.getOrDefault(null to null)
        }
        @Suppress("DEPRECATION")
        val installer = runCatching {
            packageManager.getInstallerPackageName(packageName)
        }.getOrNull()
        return installer to null
    }
}
