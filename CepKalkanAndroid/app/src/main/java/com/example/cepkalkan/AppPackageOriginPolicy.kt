package com.example.cepkalkan

import android.content.pm.ApplicationInfo
import android.content.pm.PackageManager
import android.os.Build

/**
 * Installed packages supplied by the OS or either trusted app marketplace are
 * excluded from installed-package scanning. APK files found in user storage
 * are still scanned independently.
 */
internal object AppPackageOriginPolicy {
    private val trustedStorePackages = setOf(
        "com.android.vending",
        "com.sec.android.app.samsungapps"
    )

    fun isPreinstalledSystemApp(applicationFlags: Int): Boolean {
        val systemFlags = ApplicationInfo.FLAG_SYSTEM or ApplicationInfo.FLAG_UPDATED_SYSTEM_APP
        return applicationFlags and systemFlags != 0
    }

    fun isTrustedStoreInstall(installerPackage: String?, initiatingPackage: String? = null): Boolean =
        installerPackage in trustedStorePackages || initiatingPackage in trustedStorePackages

    fun shouldSkipInstalledPackage(
        applicationFlags: Int,
        installerPackage: String?,
        initiatingPackage: String? = null
    ): Boolean = isPreinstalledSystemApp(applicationFlags) ||
        isTrustedStoreInstall(installerPackage, initiatingPackage)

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
