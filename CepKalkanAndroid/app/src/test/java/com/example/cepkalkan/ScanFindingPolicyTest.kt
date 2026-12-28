package com.example.cepkalkan

import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Test

class ScanFindingPolicyTest {
    @Test
    fun onlyHighAndCriticalYaraMatchesAreUserVisible() {
        assertFalse(ScanFindingPolicy.shouldShowYaraMatch("review"))
        assertFalse(ScanFindingPolicy.shouldShowYaraMatch("test"))
        assertFalse(ScanFindingPolicy.shouldShowYaraMatch("medium"))
        assertTrue(ScanFindingPolicy.shouldShowYaraMatch("high"))
        assertTrue(ScanFindingPolicy.shouldShowYaraMatch("CRITICAL"))
    }

    @Test
    fun exactInstalledApkCopySuppressionIsNotReportedAsCoverageFailure() {
        val note = "APK'nin paket adı, güncel imza sertifikası kümesi ve dosyanın SHA-256 değeri " +
            "kurulu APK kaynak/split dosyasıyla birebir eşleşti. Yinelenen düşük güvenli review/test " +
            "YARA eşleşmesinden 4 tanesi rapor dışı bırakıldı; high/critical seviyeli eşleşmeler korunur. " +
            "Bu bir güvenlik garantisi değildir; APK risk değerlendirmesi devam eder."

        assertEquals(null, ScanFindingPolicy.coverageReasonForReport(note))
    }

    @Test
    fun exactInstalledApkCopyDoesNotHideRealArchiveCoverageWarning() {
        val note = "APK'nin paket adı, güncel imza sertifikası kümesi ve dosyanın SHA-256 değeri " +
            "kurulu APK kaynak/split dosyasıyla birebir eşleşti. Yinelenen düşük güvenli review/test " +
            "YARA eşleşmesinden 4 tanesi rapor dışı bırakıldı; high/critical seviyeli eşleşmeler korunur. " +
            "Bu bir güvenlik garantisi değildir; APK risk değerlendirmesi devam eder. " +
            "YARA-X KISMİ KAPSAM: 3 şifreli/bozuk arşiv girdisi açılamadı."

        assertEquals(
            "YARA-X KISMİ KAPSAM: 3 şifreli/bozuk arşiv girdisi açılamadı.",
            ScanFindingPolicy.coverageReasonForReport(note)
        )
    }

    @Test
    fun ordinaryArchiveCoverageWarningsRemainVisible() {
        val note = "YARA-X KISMİ KAPSAM: arşiv girdilerinden biri okunamadı."
        assertEquals(note, ScanFindingPolicy.coverageReasonForReport(note))
    }
}
