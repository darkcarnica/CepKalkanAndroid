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
        if (mode == DeviceScanMode.QUICK && (preinstalledSystemApp || trustedStoreInstaller)) {
            return InstalledApkScanAction.SKIP
        }
        if (preinstalledSystemApp || verifiedSamsungUpdate) {
            return InstalledApkScanAction.HASH_AND_YARA
        }
        return InstalledApkScanAction.FULL_ANALYSIS
    }
}
