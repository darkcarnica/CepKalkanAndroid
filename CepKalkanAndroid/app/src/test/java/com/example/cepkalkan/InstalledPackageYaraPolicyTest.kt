package com.example.cepkalkan

import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Test

class InstalledPackageYaraPolicyTest {
    @Test
    fun matchingInstalledCopySuppressesOnlyReviewAndTestMatches() {
        val matches = listOf(
            YaraRuleMatch("review-rule", "review"),
            YaraRuleMatch("self-test-rule", "test"),
            YaraRuleMatch("high-rule", "high"),
            YaraRuleMatch("critical-rule", "critical")
        )
        val result = InstalledPackageYaraPolicy.filterMatches(
            matches,
            matchingInstalledPackageCopy = true
        )
        assertEquals(listOf("high-rule", "critical-rule"), result.map { it.ruleName })
    }

    @Test
    fun differentOrUnmatchedPackageKeepsAllYaraMatches() {
        val matches = listOf(
            YaraRuleMatch("review-rule", "review"),
            YaraRuleMatch("high-rule", "high")
        )
        val result = InstalledPackageYaraPolicy.filterMatches(
            matches,
            matchingInstalledPackageCopy = false
        )
        assertEquals(matches, result)
    }

    @Test
    fun skipsOnlySamePackageWithExactlyMatchingSignerSet() {
        assertTrue(
            InstalledPackageYaraPolicy.shouldSkipYaraScan(
                scannedPackageName = "com.samsung.android.app.spage",
                installedPackageName = "com.samsung.android.app.spage",
                scannedSignerSha256 = setOf("AABB"),
                installedSignerSha256 = setOf("AABB")
            )
        )
    }

    @Test
    fun scansSamePackageWhenSignerDoesNotMatch() {
        assertFalse(
            InstalledPackageYaraPolicy.shouldSkipYaraScan(
                scannedPackageName = "com.example.cepkalkan",
                installedPackageName = "com.example.cepkalkan",
                scannedSignerSha256 = setOf("AABB"),
                installedSignerSha256 = setOf("CCDD")
            )
        )
    }

    @Test
    fun scansDifferentPackageEvenWhenSignerMatches() {
        assertFalse(
            InstalledPackageYaraPolicy.shouldSkipYaraScan(
                scannedPackageName = "com.example.other",
                installedPackageName = "com.example.cepkalkan",
                scannedSignerSha256 = setOf("AABB"),
                installedSignerSha256 = setOf("AABB")
            )
        )
    }

    @Test
    fun scansWhenEitherSignerIsUnknown() {
        assertFalse(
            InstalledPackageYaraPolicy.shouldSkipYaraScan(
                scannedPackageName = "com.example.cepkalkan",
                installedPackageName = "com.example.cepkalkan",
                scannedSignerSha256 = emptySet(),
                installedSignerSha256 = setOf("AABB")
            )
        )
    }

    @Test
    fun scansWhenPackageIsNotCurrentlyInstalled() {
        assertFalse(
            InstalledPackageYaraPolicy.shouldSkipYaraScan(
                scannedPackageName = "com.example.newapp",
                installedPackageName = null,
                scannedSignerSha256 = setOf("AABB"),
                installedSignerSha256 = emptySet()
            )
        )
    }
}
