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
        assertTrue(text.contains("durduruldu"))
        assertFalse(text.contains("bulunmadı"))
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

        assertTrue(report.toReport().contains("bulunmadı"))
    }
}
