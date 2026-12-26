package com.example.cepkalkan

/** Keeps app-origin trust separate from confirmed threat indicators. */
internal enum class InstalledApkScanAction {
    SKIP,
    HASH_AND_YARA,
    FULL_ANALYSIS
}

internal object InstalledApkScanPolicy {
    fun action(
        mode: DeviceScanMode,
        preinstalledSystemApp: Boolean,
        trustedStoreInstaller: Boolean,
        verifiedSamsungUpdate: Boolean
    ): InstalledApkScanAction {
        // Every installed APK source is checked for exact known-threat hashes and
        // YARA-X in both modes. Trusted provenance never suppresses detection; it only
        // suppresses noisy permission/capability scoring for factory/store apps.
        if (preinstalledSystemApp || verifiedSamsungUpdate ||
            (mode == DeviceScanMode.QUICK && trustedStoreInstaller)
        ) {
            return InstalledApkScanAction.HASH_AND_YARA
        }
        return InstalledApkScanAction.FULL_ANALYSIS
    }

    /** Manifest permissions/components are package-level metadata; split APKs are hash/YARA-only. */
    fun shouldAnalyzeCapabilities(isBaseApk: Boolean, action: InstalledApkScanAction): Boolean =
        isBaseApk && action == InstalledApkScanAction.FULL_ANALYSIS
}
