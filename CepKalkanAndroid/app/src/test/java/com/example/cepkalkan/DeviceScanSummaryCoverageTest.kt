package com.example.cepkalkan

import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Test

class DeviceScanSummaryCoverageTest {
    private fun summary(
        readErrors: Int = 0,
        directoryAccessErrors: Int = 0,
        accessDeniedErrors: Int = 0,
        ioReadErrors: Int = 0,
        changedFileErrors: Int = 0,
        otherReadErrors: Int = 0,
        storageInventoryComplete: Boolean = true,
        installedApkPathsDiscovered: Int = 0,
        installedApkSourceErrors: Int = 0,
        installedApkSplitEnumerationErrors: Int = 0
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
        directoryAccessErrors = directoryAccessErrors,
        accessDeniedErrors = accessDeniedErrors,
        ioReadErrors = ioReadErrors,
        changedFileErrors = changedFileErrors,
        otherReadErrors = otherReadErrors,
        installedApkPathsDiscovered = installedApkPathsDiscovered,
        installedApkSourceErrors = installedApkSourceErrors,
        installedApkSplitEnumerationErrors = installedApkSplitEnumerationErrors
    )

    @Test
    fun fileReadErrorsMakeScanPartialWithoutFalselyFailingDirectoryWalk() {
        val result = summary(readErrors = 3)

        assertTrue(result.isPartial)
        assertTrue(result.storageInventoryComplete)
        assertFalse(result.report().contains("KAPSAM UYARISI: Android'in erişime açtığı dosya ağacının tamamı dolaşılamadı."))
        assertTrue(result.report().contains("Toplam dosya/metadata hatası: 3"))
        assertTrue(result.report().contains("Klasör dolaşımı/erişim hatası: 0"))
    }

    @Test
    fun directoryTraversalErrorsAreReportedSeparatelyAndKeepScanPartial() {
        val result = summary(readErrors = 2, directoryAccessErrors = 2, storageInventoryComplete = false)

        assertTrue(result.isPartial)
        assertTrue(result.report().contains("Klasör dolaşımı/erişim hatası: 2"))
        assertTrue(result.report().contains("KAPSAM UYARISI: Android'in erişime açtığı dosya ağacının tamamı dolaşılamadı."))
    }
    @Test
    fun reportSeparatesReadFailureCategories() {
        val result = summary(
            readErrors = 5,
            accessDeniedErrors = 1,
            ioReadErrors = 2,
            changedFileErrors = 1,
            otherReadErrors = 1
        )

        val report = result.report()
        assertTrue(report.contains("İzin reddi: 1"))
        assertTrue(report.contains("G/Ç (I/O) hatası: 2"))
        assertTrue(report.contains("Tarama sırasında değişen dosya: 1"))
        assertTrue(report.contains("Diğer sınıflandırılmış okuma hatası: 1"))
    }

    @Test
    fun installedApkSourceAndSplitCoverageIsVisibleInReport() {
        val result = summary(
            readErrors = 3,
            installedApkPathsDiscovered = 481,
            installedApkSourceErrors = 2,
            installedApkSplitEnumerationErrors = 1
        )

        val report = result.report()
        assertTrue(report.contains("Keşfedilen kurulu APK kaynak/split yolu: 481"))
        assertTrue(report.contains("Eksik/okunamayan kurulu APK ana kaynağı: 2"))
        assertTrue(report.contains("Split APK listesi alınamayan uygulama: 1"))
        assertTrue(result.isPartial)
    }

}
