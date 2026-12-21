package com.example.cepkalkan

/**
 * Identifies APK copies that exactly match an installed package by package name
 * and signer set. For such duplicates, only low-confidence review/test YARA
 * correlations are suppressed; high/critical matches are always retained.
 * This is not a trust verdict: SHA-256 and APK permission/configuration analysis continue.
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

    fun filterMatches(
        matches: List<YaraRuleMatch>,
        matchingInstalledPackageCopy: Boolean
    ): List<YaraRuleMatch> {
        if (!matchingInstalledPackageCopy) return matches
        return matches.filterNot { match ->
            match.severity.equals("review", ignoreCase = true) ||
                match.severity.equals("test", ignoreCase = true)
        }
    }
}
