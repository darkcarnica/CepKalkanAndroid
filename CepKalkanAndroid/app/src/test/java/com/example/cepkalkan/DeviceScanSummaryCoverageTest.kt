package com.example.cepkalkan

import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Test

class DeviceScanSummaryCoverageTest {
    private fun summary(
        readErrors: Int = 0,
        contentBytesRead: Long = 1024,
        cacheHits: Int = 0,
        findings: List<String> = emptyList(),
        directoryAccessErrors: Int = 0,
        accessDeniedErrors: Int = 0,
        ioReadErrors: Int = 0,
        changedFileErrors: Int = 0,
        otherReadErrors: Int = 0,
        quickExcludedDirectoryCount: Int = 0,
        quickExcludedDirectoryExamples: List<String> = emptyList(),
        storageInventoryComplete: Boolean = true,
        installedApkPathsDiscovered: Int = 0,
        installedApkSourceErrors: Int = 0,
        installedApkSplitEnumerationErrors: Int = 0,
        preinstalledSystemApks: Int = 0,
        systemApksSkippedQuick: Int = 0,
        storeInstalledAppsSkipped: Int = 0,
        preinstalledSystemApksHashed: Int = 0,
        storeInstalledAppsHashed: Int = 0,
        verifiedSamsungUpdatedApksHashed: Int = 0
    ) = DeviceScanSummary(
        mode = DeviceScanMode.DEEP,
        filesSeen = 10,
        filesHashed = 10,
        filesSkippedQuick = 0,
        appsSeen = 0,
        appsHashed = 0,
        cacheHits = cacheHits,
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
        contentBytesRead = contentBytesRead,
        discoveredBytes = 1024,
        elapsedMillis = 1000,
        storageInventoryComplete = storageInventoryComplete,
        storageVolumes = listOf("Dahili depolama"),
        cancelled = false,
        findings = findings,
        directoryAccessErrors = directoryAccessErrors,
        accessDeniedErrors = accessDeniedErrors,
        ioReadErrors = ioReadErrors,
        changedFileErrors = changedFileErrors,
        otherReadErrors = otherReadErrors,
        quickExcludedDirectoryCount = quickExcludedDirectoryCount,
        quickExcludedDirectoryExamples = quickExcludedDirectoryExamples,
        installedApkPathsDiscovered = installedApkPathsDiscovered,
        installedApkSourceErrors = installedApkSourceErrors,
        installedApkSplitEnumerationErrors = installedApkSplitEnumerationErrors,
        preinstalledSystemApks = preinstalledSystemApks,
        systemApksSkippedQuick = systemApksSkippedQuick,
        storeInstalledAppsSkipped = storeInstalledAppsSkipped,
        preinstalledSystemApksHashed = preinstalledSystemApksHashed,
        storeInstalledAppsHashed = storeInstalledAppsHashed,
        verifiedSamsungUpdatedApksHashed = verifiedSamsungUpdatedApksHashed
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

    @Test
    fun installedApkSkipPolicyAndCoverageAreExplicit() {
        val result = summary(
            preinstalledSystemApks = 42,
            systemApksSkippedQuick = 42,
            storeInstalledAppsSkipped = 12,
            preinstalledSystemApksHashed = 30,
            storeInstalledAppsHashed = 18,
            verifiedSamsungUpdatedApksHashed = 4
        )

        val report = result.report()
        assertTrue(report.contains("Sistem APK kaynağı/split toplamı: 42"))
        assertTrue(report.contains("Hızlı modda atlanan önceden yüklenmiş sistem uygulaması (paket): 42"))
        assertTrue(report.contains("Hızlı modda güvenilir mağaza kaynağı nedeniyle atlanan uygulama: 12"))
        assertTrue(report.contains("SHA-256 + YARA-X kontrol edilen sistem APK kaynağı/split: 30"))
        assertTrue(report.contains("SHA-256 kontrol edilen mağaza kaynaklı APK/split: 18"))
        assertTrue(report.contains("Doğrulanmış Samsung güncellemesi APK kaynak/split kontrolü: 4"))
        assertTrue(report.contains("temiz garantisi değildir"))
    }

    @Test
    fun partialScanDoesNotPresentNoKnownMatchAsAnUnqualifiedCleanResult() {
        val report = summary(readErrors = 1).report()

        assertTrue(report.contains("KAPSAM SINIRLI"))
        assertTrue(report.contains("kısmi analizli içerik temiz kabul edilmedi"))
        assertFalse(report.contains("Doğrulanmış zararlı SHA-256 eşleşmesi bulunmadı."))
    }

    @Test
    fun quickScanSkippedFilesAndPackagesAreNotReportedAsClean() {
        val result = summary().copy(
            mode = DeviceScanMode.QUICK,
            filesSkippedQuick = 7,
            systemApksSkippedQuick = 2,
            storeInstalledAppsSkipped = 1
        )

        assertTrue(result.isPartial)
        val report = result.report()
        assertTrue(report.contains("içerik kontrolü atlanan dosyalar temiz kabul edilmedi"))
        assertTrue(report.contains("APK içeriği/hash kontrolü atlanan uygulama paketleri temiz kabul edilmedi"))
        assertTrue(report.contains("KAPSAM SINIRLI"))
        assertFalse(report.contains("Doğrulanmış zararlı SHA-256 eşleşmesi bulunmadı."))
    }

    @Test
    fun quickScanUsesCachedSystemAndStoreApkHashesWithoutSkippingThem() {
        val result = summary(
            preinstalledSystemApks = 263,
            systemApksSkippedQuick = 0,
            storeInstalledAppsSkipped = 0,
            preinstalledSystemApksHashed = 263,
            storeInstalledAppsHashed = 91,
            verifiedSamsungUpdatedApksHashed = 8
        ).copy(mode = DeviceScanMode.QUICK)

        val report = result.report()
        assertTrue(report.contains("SHA-256 + YARA-X kontrol edilen sistem APK kaynağı/split: 263"))
        assertTrue(report.contains("SHA-256 kontrol edilen mağaza kaynaklı APK/split: 91"))
        assertTrue(report.contains("Doğrulanmış Samsung güncellemesi APK kaynak/split kontrolü: 8"))
        assertFalse(report.contains("Hızlı modda APK içeriği/hash kontrolü atlanan uygulama paketleri temiz kabul edilmedi"))
    }

    @Test
    fun subMegabyteReadCountersAreNotRoundedDownToZeroMegabytes() {
        val report = summary(contentBytesRead = 245_760L, cacheHits = 78).report()

        assertTrue(report.contains("Bu taramada SHA-256/başlık kontrolü için okunan veri: 240.0 KB"))
        assertTrue(report.contains("Önceki SHA-256 önbelleğinden yeniden kullanılan kayıt (dosya + APK): 78"))
        assertTrue(report.contains("YARA-X dosya/arşiv içeriği taraması bu okuma sayacına dahil değildir"))
    }

    @Test
    fun scanReportIncludesActionableDetailsForYaraAndDirectoryCoverageGaps() {
        val report = summary(
            readErrors = 1,
            directoryAccessErrors = 1,
            storageInventoryComplete = false,
            findings = listOf(
                "YARA-X KAPSAM NOTU: archive.zip — 2 şifreli/bozuk/okunamayan arşiv girdisi açılamadı.",
                "ERİŞİM HATASI: Android/media/example metadata okunamadı (ErrnoException)."
            )
        ).report()

        assertTrue(report.contains("KAPSAM TANILAMA AYRINTILARI"))
        assertTrue(report.contains("archive.zip"))
        assertTrue(report.contains("Android/media/example"))
    }

    @Test
    fun quickModeReportsExcludedMediaSubtreesAsIncompleteInventory() {
        val report = summary(
            quickExcludedDirectoryCount = 2,
            quickExcludedDirectoryExamples = listOf(
                "/storage/emulated/0/DCIM",
                "/storage/emulated/0/Pictures"
            ),
            storageInventoryComplete = false
        ).copy(mode = DeviceScanMode.QUICK).report()

        assertTrue(report.contains("Hızlı modda alt içeriği dolaşılmayan medya klasörü: 2"))
        assertTrue(report.contains("tam depolama kapsamı için DERİN tarama gerekir"))
        assertTrue(report.contains("/storage/emulated/0/DCIM"))
        assertTrue(report.contains("Tarama kapsamında keşfedilen veri:"))
    }

}
