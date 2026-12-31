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
        yaraScanErrors: Int = 0,
        yaraCoverageIncompleteCount: Int = 0,
        coverageDiagnostics: List<String> = emptyList(),
        coverageDiagnosticsOmitted: Int = 0,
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
        verifiedSamsungUpdatedApksHashed: Int = 0,
        yaraArchiveEntriesScanned: Int = 0,
        yaraBytesProcessed: Long = 0L,
        yaraCachedArchiveEntriesRepresented: Int = 0,
        yaraCachedContentBytesRepresented: Long = 0L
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
        yaraScanErrors = yaraScanErrors,
        yaraCoverageIncompleteCount = yaraCoverageIncompleteCount,
        readErrors = readErrors,
        contentBytesRead = contentBytesRead,
        discoveredBytes = 1024,
        elapsedMillis = 1000,
        storageInventoryComplete = storageInventoryComplete,
        storageVolumes = listOf("Dahili depolama"),
        cancelled = false,
        findings = findings,
        coverageDiagnostics = coverageDiagnostics,
        coverageDiagnosticsOmitted = coverageDiagnosticsOmitted,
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
        verifiedSamsungUpdatedApksHashed = verifiedSamsungUpdatedApksHashed,
        yaraArchiveEntriesScanned = yaraArchiveEntriesScanned,
        yaraBytesProcessed = yaraBytesProcessed,
        yaraCachedArchiveEntriesRepresented = yaraCachedArchiveEntriesRepresented,
        yaraCachedContentBytesRepresented = yaraCachedContentBytesRepresented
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
    fun installedApkSourceAndSplitErrorsIndependentlyMarkScanPartial() {
        val result = summary(
            installedApkSourceErrors = 1,
            installedApkSplitEnumerationErrors = 1
        )

        assertTrue(result.isPartial)
        val report = result.report()
        assertTrue(report.contains("KAPSAM UYARISI: Kurulu APK ana kaynağı veya split listesi eksik/okunamıyor"))
        assertTrue(report.contains("KAPSAM SINIRLI"))
        assertFalse(report.contains("Doğrulanmış zararlı SHA-256 eşleşmesi bulunmadı."))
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
    fun yaraCacheRepresentedCoverageIsNotMixedWithWorkPerformedInThisScan() {
        val report = summary(
            yaraArchiveEntriesScanned = 5,
            yaraBytesProcessed = 8192L,
            yaraCachedArchiveEntriesRepresented = 23,
            yaraCachedContentBytesRepresented = 65_536L
        ).report()

        assertTrue(report.contains("YARA-X bu taramada yeni incelenen arşiv girdisi: 5"))
        assertTrue(report.contains("YARA-X bu taramada işlenen içerik verisi: 8.0 KB"))
        assertTrue(report.contains("YARA-X önbelleğinden kapsamı temsil edilen arşiv girdisi: 23"))
        assertTrue(report.contains("YARA-X önbelleğinden kapsamı temsil edilen içerik verisi: 64.0 KB"))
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

    @Test
    fun yaraErrorsAndPartialCoverageKeepFileNamePathAndCauseInReport() {
        val report = summary(
            readErrors = 1,
            yaraScanErrors = 1,
            yaraCoverageIncompleteCount = 1,
            coverageDiagnostics = listOf(
                "YARA-X TARAMA HATASI: Cyee_SystemManager_SDK.apk (/storage/emulated/0/Download/Cyee_SystemManager_SDK.apk) | Hata: invalid CEN header (encrypted entry).",
                "YARA-X KAPSAM NOTU: large.apk (/storage/emulated/0/Download/large.apk) — Kaynak koruması: aday dosya 64 MB sınırını aştı."
            )
        ).report()

        assertTrue(report.contains("YARA-X TARAMA HATASI: Cyee_SystemManager_SDK.apk"))
        assertTrue(report.contains("/storage/emulated/0/Download/Cyee_SystemManager_SDK.apk"))
        assertTrue(report.contains("invalid CEN header (encrypted entry)"))
        assertTrue(report.contains("YARA-X KAPSAM NOTU: large.apk"))
        assertTrue(report.contains("64 MB sınırını aştı"))
    }

    @Test
    fun unreadableRarEntryKeepsArchivePathAndUnverifiedRemainderInPartialReport() {
        val result = summary(
            yaraScanErrors = 1,
            yaraCoverageIncompleteCount = 1,
            coverageDiagnostics = listOf(
                "YARA-X TARAMA HATASI: Сборка павильона(1).rar " +
                    "(/storage/43D9-1D04/Tezcan 1/Сборка павильона(1).rar) | Hata: " +
                    "RAR girdisi okunamadı (Сборка павильона\\5.jpg); " +
                    "sonraki girdiler doğrulanamadı. Bu dosya için YARA sonucu doğrulanamadı."
            )
        )

        val report = result.report()
        assertTrue(result.isPartial)
        assertTrue(report.contains("/storage/43D9-1D04/Tezcan 1/Сборка павильона(1).rar"))
        assertTrue(report.contains("RAR girdisi okunamadı (Сборка павильона\\5.jpg)"))
        assertTrue(report.contains("sonraki girdiler doğrulanamadı"))
        assertTrue(report.contains("KAPSAM SINIRLI"))
        assertFalse(report.contains("Doğrulanmış zararlı SHA-256 eşleşmesi bulunmadı."))
    }

    @Test
    fun directoryAndSymbolicLinkDiagnosticsRemainDistinctAndExplainRejectedTargets() {
        val report = summary(
            readErrors = 2,
            directoryAccessErrors = 2,
            storageInventoryComplete = false,
            coverageDiagnostics = listOf(
                "KLASÖR DOLAŞIM HATASI: /storage/emulated/0/Android/data/example | SecurityException: erişim yok",
                "SEMBOLİK BAĞLANTI HEDEFİ GÜVENLİK NEDENİYLE ATLANDI: /storage/emulated/0/link -> /data/private — hedef izin verilen depolama köklerinin dışında; takip edilmedi."
            )
        ).report()

        assertTrue(report.contains("KLASÖR DOLAŞIM HATASI: /storage/emulated/0/Android/data/example"))
        assertTrue(report.contains("SEMBOLİK BAĞLANTI HEDEFİ GÜVENLİK NEDENİYLE ATLANDI"))
        assertTrue(report.contains("/storage/emulated/0/link -> /data/private"))
        assertTrue(report.contains("takip edilmedi"))
    }

    @Test
    fun coverageDiagnosticsAreNotDroppedWhenOrdinaryFindingLimitIsReached() {
        val report = summary(
            findings = List(150) { "GENEL BULGU: $it" },
            coverageDiagnostics = listOf(
                "YARA-X TARAMA HATASI: final-item.apk | Hata: örnek motor hatası"
            )
        ).report()

        assertTrue(report.contains("YARA-X TARAMA HATASI: final-item.apk"))
        assertTrue(report.contains("örnek motor hatası"))
    }

    @Test
    fun reportExplainsThatErrorCountersCanOverlap() {
        val report = summary(
            readErrors = 1,
            otherReadErrors = 1,
            directoryAccessErrors = 1,
            yaraScanErrors = 1,
            yaraCoverageIncompleteCount = 1
        ).report()

        assertTrue(report.contains("alt sınıflandırmalarıdır"))
        assertTrue(report.contains("aynı olayı ayrıca sayabilir"))
        assertTrue(report.contains("aynı dosya için birlikte artabilir"))
        assertTrue(report.contains("benzersiz hata sayısı elde etmeyin"))
    }

    @Test
    fun reportShowsHowManyCoverageDiagnosticsWereOmittedByTheSeparateSafetyCap() {
        val report = summary(coverageDiagnosticsOmitted = 3).report()

        assertTrue(report.contains("KAPSAM TANILAMA AYRINTILARI"))
        assertTrue(report.contains("Bellek sınırı nedeniyle kaydedilemeyen kapsam tanılama ayrıntısı: 3"))
    }

}
