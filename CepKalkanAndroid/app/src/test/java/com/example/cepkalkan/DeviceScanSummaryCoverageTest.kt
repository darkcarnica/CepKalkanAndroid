package com.example.cepkalkan

import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Test

class DeviceScanSummaryCoverageTest {
    private fun summary(
        readErrors: Int = 0,
        directoryAccessErrors: Int = 0,
        storageInventoryComplete: Boolean = true
    ) = DeviceScanSummary(
        mode = DeviceScanMode.DEEP,
        filesSeen = 10,
        filesHashed = 10,
        filesSkippedQuick = 0,
        appsSeen = 0,
        appsHashed = 0,
        cacheHits = 0,
        matches = 0,
        apkThreats = 0,
        apkSuspicious = 0,
        apkReview = 0,
        apkNoKnownThreat = 0,
        apkUnverified = 0,
        reviewExtensions = 0,
        yaraRuleMatches = 0,
        yaraScanErrors = 0,
        readErrors = readErrors,
        contentBytesRead = 1024,
        discoveredBytes = 1024,
        elapsedMillis = 1000,
        storageInventoryComplete = storageInventoryComplete,
        storageVolumes = listOf("Dahili depolama"),
        cancelled = false,
        findings = emptyList(),
        directoryAccessErrors = directoryAccessErrors
    )

    @Test
    fun fileReadErrorsMakeScanPartialWithoutFalselyFailingDirectoryWalk() {
        val result = summary(readErrors = 3)

        assertTrue(result.isPartial)
        assertTrue(result.storageInventoryComplete)
        assertFalse(result.report().contains("KAPSAM UYARISI: Android'in erişime açtığı dosya ağacının tamamı dolaşılamadı."))
        assertTrue(result.report().contains("Dosya/metadata okuma hatası: 3"))
        assertTrue(result.report().contains("Klasör dolaşımı/erişim hatası: 0"))
    }

    @Test
    fun directoryTraversalErrorsAreReportedSeparatelyAndKeepScanPartial() {
        val result = summary(readErrors = 2, directoryAccessErrors = 2, storageInventoryComplete = false)

        assertTrue(result.isPartial)
        assertTrue(result.report().contains("Klasör dolaşımı/erişim hatası: 2"))
        assertTrue(result.report().contains("KAPSAM UYARISI: Android'in erişime açtığı dosya ağacının tamamı dolaşılamadı."))
    }
}
