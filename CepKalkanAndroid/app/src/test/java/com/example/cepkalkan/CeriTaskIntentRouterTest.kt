package com.example.cepkalkan

import org.junit.Assert.assertEquals
import org.junit.Assert.assertNull
import org.junit.Test

class CeriTaskIntentRouterTest {
    @Test
    fun understandsDeepScanPhrasesAndTurkishCharacters() {
        assertEquals(CeriTaskIntent.DEEP_SCAN, CeriTaskIntentRouter.resolve("Telefonu baştan sona tara").intent)
        assertEquals(CeriTaskIntent.DEEP_SCAN, CeriTaskIntentRouter.resolve("Tüm dosyaları tara").intent)
        assertEquals(CeriTaskIntent.DEEP_SCAN, CeriTaskIntentRouter.resolve("Derin tarama başlat").intent)
        assertEquals(CeriTaskIntent.DEEP_SCAN, CeriTaskIntentRouter.resolve("Telefonumu derinlemesine tara").intent)
        assertEquals(CeriTaskIntent.DEEP_SCAN, CeriTaskIntentRouter.resolve("Derinlemesine tarama yap").intent)
    }

    @Test
    fun distinguishesQuickAndSmartScan() {
        assertEquals(CeriTaskIntent.QUICK_SCAN, CeriTaskIntentRouter.resolve("Hızlı tarama yap").intent)
        assertEquals(CeriTaskIntent.SMART_SCAN, CeriTaskIntentRouter.resolve("Telefonumu güvenlik açısından kontrol et").intent)
    }

    @Test
    fun stopCommandHasPriorityOverOtherScanWords() {
        assertEquals(CeriTaskIntent.STOP_SCAN, CeriTaskIntentRouter.resolve("Derin taramayı durdur").intent)
    }

    @Test
    fun extractsUrlForExplicitLinkCheck() {
        val result = CeriTaskIntentRouter.resolve("Şu bağlantıyı kontrol et https://example.com/test.")
        assertEquals(CeriTaskIntent.CHECK_URL, result.intent)
        assertEquals("https://example.com/test", result.extractedUrl)
    }

    @Test
    fun routesOtherSecurityTasks() {
        assertEquals(CeriTaskIntent.WIFI_AUDIT, CeriTaskIntentRouter.resolve("Bağlı Wi-Fi ağını incele").intent)
        assertEquals(CeriTaskIntent.APP_AUDIT, CeriTaskIntentRouter.resolve("Yüklü uygulamaları denetle").intent)
        assertEquals(CeriTaskIntent.MESSAGE_CHECK, CeriTaskIntentRouter.resolve("Bu SMS dolandırıcılık mı kontrol et").intent)
        assertEquals(CeriTaskIntent.UPDATE_THREAT_DATABASE, CeriTaskIntentRouter.resolve("Tehdit listelerini güncelle").intent)
        assertEquals(CeriTaskIntent.UPDATE_THREAT_DATABASE, CeriTaskIntentRouter.resolve("Tehdit veritabanını yenile").intent)
        assertEquals(CeriTaskIntent.OPEN_QUARANTINE, CeriTaskIntentRouter.resolve("Karantinadaki dosyaları göster").intent)
    }

    @Test
    fun routesExplicitProtectionCommandsWithoutBlindToggling() {
        assertEquals(CeriTaskIntent.ENABLE_DOWNLOAD_PROTECTION,
            CeriTaskIntentRouter.resolve("İndirme korumasını aç").intent)
        assertEquals(CeriTaskIntent.DISABLE_DOWNLOAD_PROTECTION,
            CeriTaskIntentRouter.resolve("Dosya izlemeyi durdur").intent)
        assertEquals(CeriTaskIntent.ENABLE_DNS_PROTECTION,
            CeriTaskIntentRouter.resolve("DNS korumasını aç").intent)
        assertEquals(CeriTaskIntent.DISABLE_DNS_PROTECTION,
            CeriTaskIntentRouter.resolve("DNS korumasını kapat").intent)
    }

    @Test
    fun doesNotBroadenUnsupportedDownloadOnlyScanIntoFullScan() {
        assertEquals(CeriTaskIntent.UNSUPPORTED,
            CeriTaskIntentRouter.resolve("Sadece indirilen dosyaları tara").intent)
    }

    @Test
    fun doesNotBroadenDownloadFolderRequestsToWholeDeviceScans() {
        assertEquals(CeriTaskIntent.UNSUPPORTED,
            CeriTaskIntentRouter.resolve("Sadece indirilen dosyaları tara").intent)
        assertEquals(CeriTaskIntent.UNSUPPORTED,
            CeriTaskIntentRouter.resolve("Telefonumu güvenlik açısından kontrol et, yalnızca indirilenleri").intent)
        assertEquals(CeriTaskIntent.UNSUPPORTED,
            CeriTaskIntentRouter.resolve("Download klasörünü tara").intent)
    }

    @Test
    fun rejectsTurkishDownloadFolderScanScopeWithoutWidening() {
        assertEquals(CeriTaskIntent.UNSUPPORTED,
            CeriTaskIntentRouter.resolve("İndirme klasörünü tara").intent)
        assertEquals(CeriTaskIntent.UNSUPPORTED,
            CeriTaskIntentRouter.resolve("Sadece indirilen dosyaları denetle").intent)
        assertEquals(CeriTaskIntent.UNSUPPORTED,
            CeriTaskIntentRouter.resolve("Yalnızca Downloads klasörünü incele").intent)
        assertEquals(CeriTaskIntent.UNSUPPORTED,
            CeriTaskIntentRouter.resolve("İndirme klasöründeki dosyaları analiz et").intent)
    }

    @Test
    fun rejectsImplicitDownloadFolderThreatQuestionsInsteadOfRunningWholeDeviceScan() {
        assertEquals(CeriTaskIntent.UNSUPPORTED,
            CeriTaskIntentRouter.resolve("İndirmelerimde virüs var mı?").intent)
        assertEquals(CeriTaskIntent.UNSUPPORTED,
            CeriTaskIntentRouter.resolve("Downloads içeriğinde tehdit var mı?").intent)
        assertEquals(CeriTaskIntent.UNSUPPORTED,
            CeriTaskIntentRouter.resolve("İndirilen dosyalarım güvenli mi?").intent)
    }

    @Test
    fun doesNotBlockDownloadProtectionCommandsAsFolderScans() {
        assertEquals(CeriTaskIntent.ENABLE_DOWNLOAD_PROTECTION,
            CeriTaskIntentRouter.resolve("İndirme korumasını aç").intent)
        assertEquals(CeriTaskIntent.ENABLE_DOWNLOAD_PROTECTION,
            CeriTaskIntentRouter.resolve("Sadece indirme korumasını aç").intent)
        assertEquals(CeriTaskIntent.UNKNOWN,
            CeriTaskIntentRouter.resolve("İndirilen dosyaları otomatik olarak izlemeyi aç").intent)
    }

    @Test
    fun doesNotExecuteDestructiveOrUnknownCommands() {
        assertEquals(CeriTaskIntent.UNSUPPORTED, CeriTaskIntentRouter.resolve("Bu dosyayı sil").intent)
        assertEquals(CeriTaskIntent.UNKNOWN, CeriTaskIntentRouter.resolve("Merhaba nasılsın").intent)
        assertEquals(CeriTaskIntent.UNKNOWN, CeriTaskIntentRouter.resolve("   ").intent)
        assertNull(CeriTaskIntentRouter.resolve("Tüm dosyaları tara").extractedUrl)
    }
}
