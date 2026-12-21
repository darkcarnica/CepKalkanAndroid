package com.example.cepkalkan

import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Test

class CeriOwnApkYaraPolicyTest {
    @Test
    fun skipsOnlySamePackageWithExactlyMatchingSignerSet() {
        assertTrue(
            CeriOwnApkYaraPolicy.shouldSkipYaraScan(
                scannedPackageName = "com.example.cepkalkan",
                ownPackageName = "com.example.cepkalkan",
                scannedSignerSha256 = setOf("AABB"),
                ownSignerSha256 = setOf("AABB")
            )
        )
    }

    @Test
    fun scansSamePackageWhenSignerDoesNotMatch() {
        assertFalse(
            CeriOwnApkYaraPolicy.shouldSkipYaraScan(
                scannedPackageName = "com.example.cepkalkan",
                ownPackageName = "com.example.cepkalkan",
                scannedSignerSha256 = setOf("AABB"),
                ownSignerSha256 = setOf("CCDD")
            )
        )
    }

    @Test
    fun scansDifferentPackageEvenWhenSignerMatches() {
        assertFalse(
            CeriOwnApkYaraPolicy.shouldSkipYaraScan(
                scannedPackageName = "com.other.app",
                ownPackageName = "com.example.cepkalkan",
                scannedSignerSha256 = setOf("AABB"),
                ownSignerSha256 = setOf("AABB")
            )
        )
    }

    @Test
    fun scansWhenEitherSignerIsUnknown() {
        assertFalse(
            CeriOwnApkYaraPolicy.shouldSkipYaraScan(
                scannedPackageName = "com.example.cepkalkan",
                ownPackageName = "com.example.cepkalkan",
                scannedSignerSha256 = emptySet(),
                ownSignerSha256 = setOf("AABB")
            )
        )
    }
}
