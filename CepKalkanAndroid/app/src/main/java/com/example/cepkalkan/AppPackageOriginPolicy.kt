package com.example.cepkalkan

import android.content.pm.ApplicationInfo
import android.content.pm.PackageManager
import android.os.Build

/**
 * Excludes only factory-installed and system-updated packages from user-app
 * triage. User-installed apps remain scannable regardless of installer source:
 * a marketplace is not a security verdict.
 */
internal object AppPackageOriginPolicy {
    fun isPreinstalledSystemApp(applicationFlags: Int): Boolean {
        val systemFlags = ApplicationInfo.FLAG_SYSTEM or ApplicationInfo.FLAG_UPDATED_SYSTEM_APP
        return applicationFlags and systemFlags != 0
    }

    fun shouldSkipInstalledPackage(applicationFlags: Int): Boolean =
        isPreinstalledSystemApp(applicationFlags)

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
