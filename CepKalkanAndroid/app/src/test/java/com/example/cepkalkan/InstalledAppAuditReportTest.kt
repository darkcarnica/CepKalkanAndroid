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
    @Test
    fun reportExplainsVisibleInventoryAndEverySkipCategory() {
        val report = InstalledAppAuditReport(
            totalApps = 4,
            highRiskCount = 0,
            reviewCount = 2,
            clearCount = 2,
            errorCount = 0,
            elapsedMillis = 25,
            findings = emptyList(),
            preinstalledSystemApps = 435,
            storeInstalledAppsSkipped = 40,
            samsungUpdatedAppsSkipped = 2,
            visibleAppsCount = 482,
            ownPackageSkipped = 1
        ).toReport()

        assertTrue(report.contains("Android tarafından listelenen uygulama paketi: 482"))
        assertTrue(report.contains("İzin denetiminden atlanan önceden yüklenmiş sistem uygulaması: 435"))
        assertTrue(report.contains("İzin denetiminden atlanan güvenilir mağaza kaynaklı uygulama: 40"))
        assertTrue(report.contains("İzin denetiminden atlanan doğrulanmış Samsung güncellemesi: 2"))
        assertTrue(report.contains("Denetim için uygun kullanıcı uygulaması: 4"))
        assertTrue(report.contains("Denetlenen uygulama: 4"))
        assertTrue(report.contains("sistem ve mağaza kaynaklı APK'lar cihaz taramasında ayrıca SHA-256 + YARA-X kontrolünden geçer"))
    }

    @Test
    fun unavailableInventoryIsExplicitlyNotClean() {
        val report = InstalledAppAuditReport(
            totalApps = 0,
            highRiskCount = 0,
            reviewCount = 0,
            clearCount = 0,
            errorCount = 1,
            elapsedMillis = 25,
            findings = emptyList(),
            visibleAppsCount = 0,
            inventoryComplete = false
        ).toReport()

        assertTrue(report.contains("KAPSAM UYARISI"))
        assertTrue(report.contains("temiz kabul edilmemelidir"))
    }

    @Test
    fun perPackageAuditErrorsMakeTheAuditPartial() {
        val report = InstalledAppAuditReport(
            totalApps = 4,
            highRiskCount = 0,
            reviewCount = 1,
            clearCount = 3,
            errorCount = 2,
            elapsedMillis = 25,
            findings = emptyList(),
            visibleAppsCount = 6
        )

        assertTrue(report.isPartial)
        assertTrue(report.toReport().contains("kapsamın bir bölümü doğrulanamadı"))
        assertTrue(report.toReport().contains("Denetim hatası: 2"))
    }

    @Test
    fun unclassifiedVisiblePackagesMakeTheAuditPartial() {
        val report = InstalledAppAuditReport(
            totalApps = 3,
            highRiskCount = 0,
            reviewCount = 0,
            clearCount = 3,
            errorCount = 0,
            elapsedMillis = 25,
            findings = emptyList(),
            visibleAppsCount = 5,
            unclassifiedPackages = 2
        )

        assertTrue(report.isPartial)
        assertTrue(report.toReport().contains("sınıflandırılamadı"))
        assertTrue(report.toReport().contains("KAPSAM UYARISI"))
        assertTrue(report.toReport().contains("temiz kabul edilmemelidir"))
    }

    @Test
    fun packageAuditErrorsExplicitlyPreventCleanInterpretation() {
        val report = InstalledAppAuditReport(
            totalApps = 2,
            highRiskCount = 0,
            reviewCount = 0,
            clearCount = 2,
            errorCount = 1,
            elapsedMillis = 25,
            findings = emptyList(),
            visibleAppsCount = 3
        ).toReport()

        assertTrue(report.contains("KAPSAM UYARISI"))
        assertTrue(report.contains("paket denetiminde hata oluştu"))
        assertTrue(report.contains("temiz kabul edilmemelidir"))
    }

}
