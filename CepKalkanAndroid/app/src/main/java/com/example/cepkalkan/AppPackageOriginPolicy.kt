package com.example.cepkalkan

import android.content.pm.ApplicationInfo

/**
 * Android marks factory-installed packages with SYSTEM and factory packages
 * that later received an update with UPDATED_SYSTEM_APP.
 */
internal object AppPackageOriginPolicy {
    fun isPreinstalledSystemApp(applicationFlags: Int): Boolean {
        val systemFlags = ApplicationInfo.FLAG_SYSTEM or ApplicationInfo.FLAG_UPDATED_SYSTEM_APP
        return applicationFlags and systemFlags != 0
    }
}
