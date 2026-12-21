package com.example.cepkalkan

/**
 * Filters low-confidence YARA correlations only when an APK is byte-for-byte
 * identical to an installed base/split APK and its package/signing identity matches.
 * A matching package name or signing certificate alone is never sufficient.
 */
internal object InstalledPackageYaraPolicy {
    fun hasSamePackageAndSigners(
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

    fun isExactFileHashMatch(
        scannedApkSha256: String?,
        installedApkSha256: Set<String>
    ): Boolean {
        if (scannedApkSha256.isNullOrBlank() || installedApkSha256.isEmpty()) return false
        return installedApkSha256.any { it.equals(scannedApkSha256, ignoreCase = true) }
    }

    fun filterMatches(
        matches: List<YaraRuleMatch>,
        exactInstalledApkCopy: Boolean
    ): List<YaraRuleMatch> {
        if (!exactInstalledApkCopy) return matches
        return matches.filterNot { match ->
            match.severity.equals("review", ignoreCase = true) ||
                match.severity.equals("test", ignoreCase = true)
        }
    }
}
