package com.example.cepkalkan

import org.junit.Assert.assertTrue
import org.junit.Assert.assertFalse
import java.util.Base64
import org.junit.Test

class YaraNativeEnginePolicyTest {
    private val mib = 1024L * 1024L

    @Test
    fun lowResourceProfileSkipsOnlyYaraForCandidatesOver64MiB() {
        assertTrue(YaraNativeEngine.isWithinYaraSizeLimit(64L * mib, lowResourceMode = true))
        assertTrue(!YaraNativeEngine.isWithinYaraSizeLimit(64L * mib + 1L, lowResourceMode = true))
    }

    @Test
    fun largeApkArchivesUseBoundedEntryScanningInsteadOfBeingSkippedByFileSize() {
        assertTrue(!YaraNativeEngine.shouldSkipYaraBySize("apk", 64L * mib + 1L, lowResourceMode = true))
        assertTrue(!YaraNativeEngine.shouldSkipYaraBySize("apks", 256L * mib + 1L, lowResourceMode = false))
        assertTrue(YaraNativeEngine.shouldSkipYaraBySize("exe", 64L * mib + 1L, lowResourceMode = true))
    }

    @Test
    fun regularProfileRetains256MiBYaraLimit() {
        assertTrue(YaraNativeEngine.isWithinYaraSizeLimit(256L * mib, lowResourceMode = false))
        assertTrue(!YaraNativeEngine.isWithinYaraSizeLimit(256L * mib + 1L, lowResourceMode = false))
    }

    @Test
    fun emptyFilesAreNotYaraCandidatesBySize() {
        assertTrue(!YaraNativeEngine.isWithinYaraSizeLimit(0L, lowResourceMode = true))
    }

    @Test
    fun embeddedArchiveEntriesAreHashedOnlyWhenThreatHashesExist() {
        assertFalse(YaraNativeEngine.shouldHashEmbeddedArchiveEntries(emptySet()))
        assertTrue(
            YaraNativeEngine.shouldHashEmbeddedArchiveEntries(
                setOf("0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef")
            )
        )
    }

    @Test
    fun archiveEntriesAreNotCappedAtTheOld64MiBLimit() {
        assertTrue(YaraNativeEngine.isWithinArchiveEntrySizeLimit(64L * mib + 1L))
        assertTrue(YaraNativeEngine.isWithinArchiveEntrySizeLimit(512L * mib))
        assertTrue(YaraNativeEngine.isWithinArchiveEntrySizeLimit(4L * 1024L * mib))
        assertFalse(YaraNativeEngine.isWithinArchiveEntrySizeLimit(4L * 1024L * mib + 1L))
        assertTrue(YaraNativeEngine.isWithinArchiveEntrySizeLimit(-1L))
    }

    @Test
    fun selfTestIndicatorsAreEncodedInsteadOfEmbeddedAsPlaintext() {
        val encoded = YaraNativeEngine.SELF_TEST_PAYLOAD_BASE64
        val decoded = String(Base64.getDecoder().decode(encoded), Charsets.US_ASCII)

        assertTrue(decoded.contains("EICAR-STANDARD-ANTIVIRUS-TEST-FILE"))
        assertTrue(decoded.contains("android.app.action.DEVICE_ADMIN_ENABLED"))
        assertFalse(encoded.contains("EICAR-STANDARD-ANTIVIRUS-TEST-FILE"))
        assertFalse(encoded.contains("android.app.action.DEVICE_ADMIN_ENABLED"))
    }

    @Test
    fun archiveCoverageReportNamesEachIndependentSkipReason() {
        val budget = YaraNativeEngine.ArchiveBudget(
            scannedEntries = 4,
            bytes = 8L * mib,
            unreadableEntries = 2,
            unsupportedEntries = 3,
            oversizedEntries = 1,
            depthLimitedEntries = 2,
            depthLimitReached = true,
            expandedLimitReached = true,
            temporaryStorageLimitReached = true,
            limited = true
        )

        val report = YaraNativeEngine.archiveCoverageNote("sample.apks", budget)
            ?: error("Expected incomplete archive coverage report")

        assertTrue(report.contains("2 şifreli/bozuk/okunamayan arşiv girdisi"))
        assertTrue(report.contains("3 desteklenmeyen arşiv biçimli girdi yalnızca ham bayt düzeyinde incelendi"))
        assertTrue(report.contains("1 girdi tekil güvenli açma sınırını aştı"))
        assertTrue(report.contains("2 iç içe arşiv girdisi derinlik sınırı nedeniyle açılamadı"))
        assertTrue(report.contains("toplam genişletilmiş veri sınırına ulaşıldı"))
        assertTrue(report.contains("geçici depolama alanı güvenlik payı nedeniyle yetersiz kaldı"))
        assertTrue(report.contains("iç içe arşiv derinliği sınırına ulaşıldı"))
        assertTrue(report.contains("Atlanan girdiler temiz kabul edilmedi"))
    }

    @Test
    fun completeArchiveCoverageDoesNotEmitAnIncompleteWarning() {
        val report = YaraNativeEngine.archiveCoverageNote(
            "sample.apk",
            YaraNativeEngine.ArchiveBudget(scannedEntries = 3, bytes = 1024)
        )

        assertTrue(report == null)
    }

}
