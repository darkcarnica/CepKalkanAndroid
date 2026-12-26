package com.example.cepkalkan

import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Test

class ScanPolicyTest {
    @Test
    fun deepModeHashesAllExtensionsAndCanReuseFreshHashCacheEntries() {
        assertTrue(ScanPolicy.shouldHash(DeviceScanMode.DEEP, ".jpg"))
        assertTrue(ScanPolicy.shouldHash(DeviceScanMode.DEEP, ".mp4"))
        assertTrue(ScanPolicy.shouldHash(DeviceScanMode.DEEP, ".dat"))
        val now = 10_000_000L
        assertTrue(ScanPolicy.isHashCacheEntryFresh(now - 1L, now))
    }

    @Test
    fun hashCacheRequiresFullRevalidationAfterTwentyFourHours() {
        // Keep the 24-hour boundary samples positive; freshness also rejects
        // zero/negative timestamps as invalid cache metadata.
        val now = 100_000_000L
        val interval = ScanPolicy.HASH_CACHE_REVALIDATION_INTERVAL_MS

        assertTrue(ScanPolicy.isHashCacheEntryFresh(now - 1L, now))
        assertTrue(ScanPolicy.isHashCacheEntryFresh(now - interval + 1L, now))
        assertFalse(ScanPolicy.isHashCacheEntryFresh(now - interval, now))
        assertFalse(ScanPolicy.isHashCacheEntryFresh(0L, now))
        assertFalse(ScanPolicy.isHashCacheEntryFresh(now + 1L, now))
    }

    @Test
    fun quickModeRetainsSelectiveHashingAndCacheOptimization() {
        assertTrue(ScanPolicy.shouldHash(DeviceScanMode.QUICK, ".apk"))
        assertFalse(ScanPolicy.shouldHash(DeviceScanMode.QUICK, ".jpg"))
        assertTrue(ScanPolicy.isHashCacheEntryFresh(9_999_999L, 10_000_000L))
    }
}
