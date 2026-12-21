package com.example.cepkalkan

/**
 * Skips generic YARA correlation only for an APK that exactly matches an
 * installed package by package name and signer set. This is not a trust verdict:
 * SHA-256 and APK permission/configuration analysis continue independently.
 */
internal object InstalledPackageYaraPolicy {
    fun shouldSkipYaraScan(
        scannedPackageName: String?,
        installedPackageName: String?,
        scannedSignerSha256: Set<String>,
        installedSignerSha256: Set<String>
    ): Boolean {
        if (scannedPackageName.isNullOrBlank()) return false
        if (installedPackageName != scannedPackageName) return false
        if (scannedSignerSha256.isEmpty() || installedSignerSha256.isEmpty()) return false
        return scannedSignerSha256 == installedSignerSha256
    }
}
