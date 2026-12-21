package com.example.cepkalkan

import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Test

class InstalledPackageYaraPolicyTest {
    private val matches = listOf(
        YaraRuleMatch("review-rule", "review"),
        YaraRuleMatch("self-test-rule", "test"),
        YaraRuleMatch("high-rule", "high"),
        YaraRuleMatch("critical-rule", "critical")
    )

    @Test
    fun exactInstalledApkCopySuppressesOnlyReviewAndTestMatches() {
        val exactCopy = InstalledPackageYaraPolicy.hasSamePackageAndSigners(
            scannedPackageName = "com.example.app",
            installedPackageName = "com.example.app",
            scannedSignerSha256 = setOf("AABB"),
            installedSignerSha256 = setOf("AABB")
        ) && InstalledPackageYaraPolicy.isExactFileHashMatch(
            scannedApkSha256 = "a".repeat(64),
            installedApkSha256 = setOf("A".repeat(64))
        )

        val result = InstalledPackageYaraPolicy.filterMatches(matches, exactInstalledApkCopy = exactCopy)
        assertEquals(listOf("high-rule", "critical-rule"), result.map { it.ruleName })
    }

    @Test
    fun samePackageAndSignerButDifferentApkBytesKeepsReviewMatches() {
        val sameIdentity = InstalledPackageYaraPolicy.hasSamePackageAndSigners(
            scannedPackageName = "com.example.app",
            installedPackageName = "com.example.app",
            scannedSignerSha256 = setOf("AABB"),
            installedSignerSha256 = setOf("AABB")
        )
        val exactCopy = sameIdentity && InstalledPackageYaraPolicy.isExactFileHashMatch(
            scannedApkSha256 = "a".repeat(64),
            installedApkSha256 = setOf("B".repeat(64))
        )
        assertFalse(exactCopy)
        assertEquals(matches, InstalledPackageYaraPolicy.filterMatches(matches, exactInstalledApkCopy = exactCopy))
    }

    @Test
    fun packageOrSignerMismatchNeverSuppressesMatches() {
        assertFalse(
            InstalledPackageYaraPolicy.hasSamePackageAndSigners(
                scannedPackageName = "com.example.other",
                installedPackageName = "com.example.app",
                scannedSignerSha256 = setOf("AABB"),
                installedSignerSha256 = setOf("AABB")
            )
        )
        assertFalse(
            InstalledPackageYaraPolicy.hasSamePackageAndSigners(
                scannedPackageName = "com.example.app",
                installedPackageName = "com.example.app",
                scannedSignerSha256 = setOf("AABB"),
                installedSignerSha256 = setOf("CCDD")
            )
        )
    }

    @Test
    fun missingOrUnknownFileHashNeverSuppressesMatches() {
        assertFalse(InstalledPackageYaraPolicy.isExactFileHashMatch(null, setOf("A".repeat(64))))
        assertFalse(InstalledPackageYaraPolicy.isExactFileHashMatch("A".repeat(64), emptySet()))
    }
}
