package com.example.cepkalkan

import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Test

class InstalledAppAuditReportTest {
    @Test
    fun cancelledAuditDoesNotClaimThatNoIssuesWereFound() {
        val report = InstalledAppAuditReport(
            totalApps = 0,
            highRiskCount = 0,
            reviewCount = 0,
            clearCount = 0,
            errorCount = 0,
            elapsedMillis = 25,
            findings = emptyList(),
            cancelled = true
        )

        val text = report.toReport()
        assertTrue(text.contains("tamamlanmadı"))
        assertTrue(text.contains("kısmidir"))
        assertFalse(text.contains("doğrulanmış tehdit bulunmadı"))
    }

    @Test
    fun completedEmptyAuditReportsNoFindings() {
        val report = InstalledAppAuditReport(
            totalApps = 3,
            highRiskCount = 0,
            reviewCount = 0,
            clearCount = 3,
            errorCount = 0,
            elapsedMillis = 25,
            findings = emptyList()
        )

        val text = report.toReport()
        assertTrue(text.contains("Görünür yüklü uygulama envanteri denetlendi."))
        assertTrue(text.contains("ana raporda listelenmez"))
        assertFalse(text.contains("3 temiz uygulama"))
        assertFalse(text.contains("bulunmadı"))
    }
}
