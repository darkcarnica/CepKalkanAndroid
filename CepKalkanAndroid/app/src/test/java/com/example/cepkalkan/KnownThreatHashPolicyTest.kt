package com.example.cepkalkan

import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Test

class KnownThreatHashPolicyTest {
    @Test
    fun exactKnownSha256MatchesAcrossOriginsAndCapabilityAnalysisExceptions() {
        val known = "ab".repeat(32)
        val hashes = setOf(known)

        val deepScanActions = listOf(
            InstalledApkScanPolicy.action(
                DeviceScanMode.DEEP,
                preinstalledSystemApp = true,
                trustedStoreInstaller = false,
                verifiedSamsungUpdate = false
            ),
            InstalledApkScanPolicy.action(
                DeviceScanMode.DEEP,
                preinstalledSystemApp = false,
                trustedStoreInstaller = true,
                verifiedSamsungUpdate = false
            ),
            InstalledApkScanPolicy.action(
                DeviceScanMode.DEEP,
                preinstalledSystemApp = false,
                trustedStoreInstaller = false,
                verifiedSamsungUpdate = true
            ),
            InstalledApkScanPolicy.action(
                DeviceScanMode.DEEP,
                preinstalledSystemApp = false,
                trustedStoreInstaller = false,
                verifiedSamsungUpdate = false
            )
        )

        assertEquals(
            listOf(
                InstalledApkScanAction.HASH_AND_YARA,
                InstalledApkScanAction.FULL_ANALYSIS,
                InstalledApkScanAction.HASH_AND_YARA,
                InstalledApkScanAction.FULL_ANALYSIS
            ),
            deepScanActions
        )
        // A known hash remains a confirmed match regardless of the capability-analysis branch.
        deepScanActions.forEach { action ->
            assertTrue(action != InstalledApkScanAction.SKIP)
            assertTrue(KnownThreatHashPolicy.matches(known, hashes))
        }
    }

    @Test
    fun hashMatchingIsCaseInsensitiveButRequiresExactSha256() {
        val known = "cd".repeat(32)
        assertTrue(KnownThreatHashPolicy.matches(known.uppercase(), setOf(known)))
        assertFalse(KnownThreatHashPolicy.matches("cd".repeat(31) + "ce", setOf(known)))
        assertFalse(KnownThreatHashPolicy.matches("not-a-hash", setOf(known)))
        // Even a malformed trusted-list row must never turn a non-SHA-256 value into a verdict.
        val malformed = "zz".repeat(32)
        assertFalse(KnownThreatHashPolicy.matches(malformed, setOf(malformed)))
        assertFalse(KnownThreatHashPolicy.matches("a".repeat(63), setOf("a".repeat(63))))
    }
}
