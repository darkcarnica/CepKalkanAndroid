package com.example.cepkalkan

import java.util.zip.ZipEntry
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Test

class YaraArchiveScanPolicyTest {
    @Test
    fun deepScanKeepsMediaAndResourceEntriesInScope() {
        assertTrue(YaraNativeEngine.shouldScanArchiveEntry(ZipEntry("res/drawable/icon.png")))
        assertTrue(YaraNativeEngine.shouldScanArchiveEntry(ZipEntry("assets/audio/notice.ogg")))
        assertTrue(YaraNativeEngine.shouldScanArchiveEntry(ZipEntry("resources.arsc")))
    }

    @Test
    fun lowResourceQuickScanSkipsOnlyExplicitStaticResourceTypes() {
        listOf(
            "res/drawable/icon.png",
            "assets/audio/notice.ogg",
            "resources.arsc"
        ).forEach { name ->
            assertFalse(
                YaraNativeEngine.shouldScanArchiveEntry(
                    ZipEntry(name),
                    lowResourceQuickMode = true
                )
            )
        }

        listOf(
            "AndroidManifest.xml",
            "classes.dex",
            "lib/arm64-v8a/libpayload.so",
            "assets/payload.bin",
            "assets/update.js",
            "res/raw/nested.zip",
            "assets/extensionless"
        ).forEach { name ->
            assertTrue(
                "QUICK must retain executable, code, manifest, archive and unknown entries: $name",
                YaraNativeEngine.shouldScanArchiveEntry(
                    ZipEntry(name),
                    lowResourceQuickMode = true
                )
            )
        }
    }

    @Test
    fun lowResourceQuickCacheCannotBeReusedAsAFullDeepScanResult() {
        val quickContext = YaraNativeEngine.cachePolicyContext(
            installedPackageName = "com.example.sample",
            lowResourceQuickMode = true
        )
        val deepContext = YaraNativeEngine.cachePolicyContext(
            installedPackageName = "com.example.sample",
            lowResourceQuickMode = false
        )
        assertTrue(quickContext != deepContext)
        assertTrue(quickContext.contains("low-resource-quick-static-filter-v1"))
        assertTrue(deepContext.contains("full-archive-members-v1"))
    }

    @Test
    fun onlyQuickStaticResourceOmissionsQualifyForPartialResultCaching() {
        val policyOnly = YaraNativeEngine.ArchiveBudget(
            quickSkippedEntries = 2,
            lowResourceQuickMode = true,
            limited = true
        )
        assertTrue(policyOnly.isCacheableQuickPartial)

        val unreadable = YaraNativeEngine.ArchiveBudget(
            quickSkippedEntries = 2,
            unreadableEntries = 1,
            lowResourceQuickMode = true,
            limited = true
        )
        assertFalse(unreadable.isCacheableQuickPartial)

        val fullScan = YaraNativeEngine.ArchiveBudget(
            quickSkippedEntries = 2,
            lowResourceQuickMode = false,
            limited = true
        )
        assertFalse(fullScan.isCacheableQuickPartial)
    }

    @Test
    fun quickArchiveCoverageExplainsSkippedStaticEntries() {
        val budget = YaraNativeEngine.ArchiveBudget(
            quickSkippedEntries = 3,
            lowResourceQuickMode = true,
            limited = true
        )
        val note = YaraNativeEngine.archiveCoverageNote("sample.apk", budget)
        assertTrue(note.orEmpty().contains("3 arşiv girdisi"))
        assertTrue(note.orEmpty().contains("Atlanan girdiler temiz kabul edilmedi"))
    }

    @Test
    fun failedSolidArchiveEntryRequiresStoppingBeforeLaterEntries() {
        assertTrue(YaraNativeEngine.shouldStopSequentialArchiveAfterUnreadableEntry(0, 1))
        assertTrue(YaraNativeEngine.shouldStopSequentialArchiveAfterUnreadableEntry(2, 3))
        assertFalse(YaraNativeEngine.shouldStopSequentialArchiveAfterUnreadableEntry(2, 2))
    }

    @Test
    fun solidArchiveFailureMessageNamesEntryAndUnverifiedRemainder() {
        assertTrue(
            YaraNativeEngine.sequentialArchiveEntryFailureMessage(
                "RAR",
                "Сборка павильона\\5.jpg"
            ).contains("RAR girdisi okunamadı (Сборка павильона\\5.jpg); sonraki girdiler doğrulanamadı.")
        )
        assertTrue(
            YaraNativeEngine.sequentialArchiveEntryFailureMessage(
                "7z",
                "payload.bin"
            ).contains("7z girdisi okunamadı (payload.bin); sonraki girdiler doğrulanamadı.")
        )
    }

    @Test
    fun bundledRuleSourcesStayExcludedFromPayloadScanning() {
        assertFalse(YaraNativeEngine.shouldScanArchiveEntry(ZipEntry("rules/ceri.yar")))
        assertFalse(
            YaraNativeEngine.shouldScanArchiveEntry(
                ZipEntry("rules/ceri.yara"),
                lowResourceQuickMode = true
            )
        )
    }
}
