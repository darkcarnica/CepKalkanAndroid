package com.example.cepkalkan

import java.text.Normalizer
import java.util.Locale

/**
 * Safe, on-device command routing for existing Çeri actions.
 *
 * This is the deterministic fallback layer. It deliberately does not claim to run
 * Bilge-Embedding-1B: an Android 8–17 compatible, memory-bounded inference runtime
 * must be validated before the optional Bilge semantic scorer is connected.
 */
enum class CeriTaskIntent {
    HELP,
    SMART_SCAN,
    QUICK_SCAN,
    DEEP_SCAN,
    STOP_SCAN,
    CHECK_URL,
    WIFI_AUDIT,
    APP_AUDIT,
    MESSAGE_CHECK,
    ENABLE_DOWNLOAD_PROTECTION,
    DISABLE_DOWNLOAD_PROTECTION,
    ENABLE_DNS_PROTECTION,
    DISABLE_DNS_PROTECTION,
    UPDATE_THREAT_DATABASE,
    SELECT_APK,
    OPEN_QUARANTINE,
    UNSUPPORTED,
    UNKNOWN
}

data class CeriTaskResolution(
    val intent: CeriTaskIntent,
    val extractedUrl: String? = null
)

object CeriTaskIntentRouter {
    private val urlPattern = Regex("""(?i)(https?://[^\s<>()]+|www\.[^\s<>()]+)""")

    fun resolve(command: String): CeriTaskResolution {
        val normalized = normalize(command)
        if (normalized.isBlank()) return CeriTaskResolution(CeriTaskIntent.UNKNOWN)

        // Download-folder scans are not implemented. Never broaden a narrower request.
        val asksForDownloadScope =
            containsAny(normalized, "indirilen", "indirme", "download", "downloads")
        val hasScanAction = containsAny(
            normalized,
            "tara", "tarama", "tarat", "scan", "guvenlik kontrolu",
            "kontrol et", "kontrol", "incele", "inceleme", "denetle",
            "denetim", "analiz et", "gozden gecir", "bak", "var mi",
            "virus", "zararli", "tehdit", "supheli", "guvenli mi", "tehlikeli"
        )
        val mentionsOnlyDownloadFiles =
            containsAny(normalized, "sadece", "yalnizca", "yalniz") &&
                containsAny(normalized, "indirilen", "download dosya")
        val asksForNarrowFolder =
            containsAny(normalized, "klasor", "folder", "downloads") || mentionsOnlyDownloadFiles
        if (asksForDownloadScope && (hasScanAction || asksForNarrowFolder)) {
            return CeriTaskResolution(CeriTaskIntent.UNSUPPORTED)
        }

        if (containsAny(normalized, "komut yardimi", "desteklenen gorevler", "neler yapabilirsin", "yardim goster")) {
            return CeriTaskResolution(CeriTaskIntent.HELP)
        }

        if (containsAny(normalized, "taramayi durdur", "tarama durdur", "taramayi iptal et", "taramayi kes")) {
            return CeriTaskResolution(CeriTaskIntent.STOP_SCAN)
        }

        if (containsAny(normalized, "indirme korumasini kapat", "dosya izlemeyi durdur", "indirme izlemesini durdur")) {
            return CeriTaskResolution(CeriTaskIntent.DISABLE_DOWNLOAD_PROTECTION)
        }
        if (containsAny(normalized, "indirme korumasini ac", "dosya izlemeyi baslat", "indirme izlemesini baslat")) {
            return CeriTaskResolution(CeriTaskIntent.ENABLE_DOWNLOAD_PROTECTION)
        }

        if (containsAny(normalized, "dns korumasini kapat", "dns filtrelemeyi kapat", "dns engellemeyi durdur")) {
            return CeriTaskResolution(CeriTaskIntent.DISABLE_DNS_PROTECTION)
        }
        if (containsAny(normalized, "dns korumasini ac", "dns filtrelemeyi baslat", "dns engellemeyi baslat")) {
            return CeriTaskResolution(CeriTaskIntent.ENABLE_DNS_PROTECTION)
        }

        if (containsAny(normalized, "derin tara", "derin tarama", "derinlemesine tara",
                "derinlemesine tarama", "telefonumu derinlemesine tara", "tam tarama", "tum dosyalari tara",
                "butun dosyalari tara", "tum depolamayi tara", "bastan sona tara", "komple tara", "her seyi tara")) {
            return CeriTaskResolution(CeriTaskIntent.DEEP_SCAN)
        }

        if (containsAny(normalized, "hizli tara", "hizli tarama", "hizli guvenlik kontrolu")) {
            return CeriTaskResolution(CeriTaskIntent.QUICK_SCAN)
        }

        val extractedUrl = urlPattern.find(command)?.value?.trimEnd('.', ',', ';', ')', ']', '}', '!')

        if (containsAny(normalized, "tehdit listesini guncelle", "tehdit listelerini guncelle",
                "veritabanini guncelle", "tehdit veritabanini yenile", "guvenlik veritabanini yenile")) {
            return CeriTaskResolution(CeriTaskIntent.UPDATE_THREAT_DATABASE)
        }

        if (containsAny(normalized, "wifi guvenligini kontrol et", "wifi agini kontrol et",
                "wifi agini incele", "wi fi guvenligini kontrol et", "bagli wi fi agini incele", "kablosuz agi kontrol et", "bagli agi incele", "ag guvenligini denetle")) {
            return CeriTaskResolution(CeriTaskIntent.WIFI_AUDIT)
        }

        if (containsAny(normalized, "yuklu uygulamalari denetle", "uygulamalari denetle",
                "uygulama izinlerini kontrol et", "uygulama guvenlik denetimi", "yuklu uygulamalari kontrol et")) {
            return CeriTaskResolution(CeriTaskIntent.APP_AUDIT)
        }

        if (containsAny(normalized, "sms kontrol", "mesaji kontrol et", "mesaji incele",
                "dolandiricilik kontrolu", "mesaj guvenli mi", "bu mesaj dolandiricilik mi", "bu sms dolandiricilik mi")) {
            return CeriTaskResolution(CeriTaskIntent.MESSAGE_CHECK)
        }

        if (containsAny(normalized, "apk incele", "apk analiz et", "apk kontrol et", "apk dosyasini incele")) {
            return CeriTaskResolution(CeriTaskIntent.SELECT_APK)
        }

        if (containsAny(normalized, "karantinayi ac", "karantinadaki dosyalari goster", "karantina dosyalarini goster")) {
            return CeriTaskResolution(CeriTaskIntent.OPEN_QUARANTINE)
        }

        if (containsAny(normalized, "url kontrol", "url incele", "link kontrol", "linki incele",
                "baglanti kontrol", "site guvenli mi", "adres guvenli mi", "bu linki kontrol et")) {
            return CeriTaskResolution(CeriTaskIntent.CHECK_URL, extractedUrl)
        }

        if (extractedUrl != null && containsAny(normalized, "kontrol et", "guvenli mi", "incele")) {
            return CeriTaskResolution(CeriTaskIntent.CHECK_URL, extractedUrl)
        }

        if (containsAny(normalized, "akilli tarama", "telefonumu tara", "telefonu tara", "cihazi tara",
                "telefonumu kontrol et", "telefonumu guvenlik acisindan kontrol et", "cihazi kontrol et", "guvenlik kontrolu yap", "genel guvenlik kontrolu",
                "tarama baslat")) {
            return CeriTaskResolution(CeriTaskIntent.SMART_SCAN)
        }

        // Avoid interpreting destructive or unspecified requests as a scan.
        // Match complete words/phrases only: substring matching "sil" also matches
        // harmless Turkish words such as "nasılsın" after normalization.
        if (containsWholePhrase(normalized, "sil", "dosyayi kaldir", "temizle", "karantinaya al")) {
            return CeriTaskResolution(CeriTaskIntent.UNSUPPORTED)
        }

        return CeriTaskResolution(CeriTaskIntent.UNKNOWN)
    }

    private fun containsAny(value: String, vararg phrases: String): Boolean =
        phrases.any { phrase -> value.contains(phrase) }

    private fun containsWholePhrase(value: String, vararg phrases: String): Boolean =
        phrases.any { phrase ->
            Regex("""(?<![a-z0-9])${Regex.escape(phrase)}(?![a-z0-9])""").containsMatchIn(value)
        }

    private fun normalize(value: String): String {
        val turkishLower = value.lowercase(Locale.forLanguageTag("tr"))
        return Normalizer.normalize(turkishLower, Normalizer.Form.NFD)
            .replace(Regex("\\p{Mn}+"), "")
            .replace('ı', 'i')
            .replace('-', ' ')
            .replace(Regex("[^a-z0-9:/?._]+"), " ")
            .trim()
            .replace(Regex("\\s+"), " ")
    }
}
