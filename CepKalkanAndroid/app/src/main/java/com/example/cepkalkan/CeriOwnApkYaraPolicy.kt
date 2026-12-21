package com.example.cepkalkan

/**
 * Excludes only Çeri APK copies whose package name and signer set both match
 * the currently installed app. A same-name APK with a different signer is scanned.
 */
internal object CeriOwnApkYaraPolicy {
    fun shouldSkipYaraScan(
        scannedPackageName: String?,
        ownPackageName: String,
        scannedSignerSha256: Set<String>,
        ownSignerSha256: Set<String>
    ): Boolean {
        if (ownPackageName.isBlank() || scannedPackageName != ownPackageName) return false
        if (scannedSignerSha256.isEmpty() || ownSignerSha256.isEmpty()) return false
        return scannedSignerSha256 == ownSignerSha256
    }
}
