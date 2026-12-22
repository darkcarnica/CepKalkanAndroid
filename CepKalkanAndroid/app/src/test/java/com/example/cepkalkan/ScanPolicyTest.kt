package com.example.cepkalkan

import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Test

class ScanPolicyTest {
    @Test
    fun deepModeHashesAllExtensionsAndNeverUsesHashCache() {
        assertTrue(ScanPolicy.shouldHash(DeviceScanMode.DEEP, ".jpg"))
        assertTrue(ScanPolicy.shouldHash(DeviceScanMode.DEEP, ".mp4"))
        assertTrue(ScanPolicy.shouldHash(DeviceScanMode.DEEP, ".dat"))
        assertFalse(ScanPolicy.shouldUseHashCache(DeviceScanMode.DEEP))
    }

    @Test
    fun quickModeRetainsSelectiveHashingAndCacheOptimization() {
        assertTrue(ScanPolicy.shouldHash(DeviceScanMode.QUICK, ".apk"))
        assertFalse(ScanPolicy.shouldHash(DeviceScanMode.QUICK, ".jpg"))
        assertTrue(ScanPolicy.shouldUseHashCache(DeviceScanMode.QUICK))
    }
}
