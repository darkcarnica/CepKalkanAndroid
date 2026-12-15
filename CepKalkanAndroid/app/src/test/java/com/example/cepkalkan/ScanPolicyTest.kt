package com.example.cepkalkan

import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Test

class ScanPolicyTest {
    @Test
    fun quickModeHashesInstallersExecutablesAndArchives() {
        listOf(".apk", ".exe", ".dll", ".so", ".msi", ".zip", ".7z", ".jar")
            .forEach { assertTrue("$it must be fully hashed", ScanPolicy.shouldHash(DeviceScanMode.QUICK, it)) }
    }

    @Test
    fun quickModeHashesCommonOfficeDocumentsAndPdf() {
        listOf(".docm", ".docx", ".xlsm", ".xlsx", ".pptm", ".pdf")
            .forEach { assertTrue("$it must be fully hashed", ScanPolicy.shouldHash(DeviceScanMode.QUICK, it)) }
    }

    @Test
    fun quickModeSkipsFullHashForOrdinaryMedia() {
        listOf(".jpg", ".jpeg", ".png", ".mp4", ".mkv", ".mp3", ".flac")
            .forEach { assertFalse("$it should use header-only inspection", ScanPolicy.shouldHash(DeviceScanMode.QUICK, it)) }
    }

    @Test
    fun quickModePrioritizesHighRiskFoldersAndSkipsLargeMediaLibraries() {
        assertEquals(listOf("Download", "Documents", "Android/media"), ScanPolicy.priorityFolders(DeviceScanMode.QUICK))
        listOf("DCIM", "Pictures", "Movies", "Music", "Podcasts", ".thumbnails")
            .forEach { assertFalse("$it should be skipped in quick mode", ScanPolicy.shouldDescendInto(DeviceScanMode.QUICK, it)) }
        assertTrue(ScanPolicy.shouldDescendInto(DeviceScanMode.QUICK, "Download"))
        assertTrue(ScanPolicy.shouldDescendInto(DeviceScanMode.QUICK, "Android"))
    }

    @Test
    fun deepModeDoesNotSkipDirectoriesOrExtensions() {
        listOf(".jpg", ".mp4", ".mp3", ".unknown", "")
            .forEach { assertTrue(ScanPolicy.shouldHash(DeviceScanMode.DEEP, it)) }
        listOf("DCIM", "Pictures", "Movies", "Music")
            .forEach { assertTrue(ScanPolicy.shouldDescendInto(DeviceScanMode.DEEP, it)) }
    }

    @Test
    fun quickModeDetectsExecutablesDisguisedAsOtherExtensions() {
        assertTrue(ScanPolicy.requiresFullHashFromHeader(byteArrayOf(0x7f, 0x45, 0x4c, 0x46).map { it.toByte() }.toByteArray()))
        assertTrue(ScanPolicy.requiresFullHashFromHeader(byteArrayOf(0x4d, 0x5a).map { it.toByte() }.toByteArray()))
        assertTrue(ScanPolicy.requiresFullHashFromHeader(byteArrayOf(0x50, 0x4b, 0x03, 0x04).map { it.toByte() }.toByteArray()))
    }

    private fun assertEquals(expected: Any, actual: Any) {
        org.junit.Assert.assertEquals(expected, actual)
    }
}
