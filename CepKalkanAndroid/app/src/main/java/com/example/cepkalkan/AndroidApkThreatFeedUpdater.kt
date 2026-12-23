package com.example.cepkalkan

import android.content.Context
import java.io.IOException

data class AndroidApkThreatFeedUpdateResult(
    val importedSha256Count: Int,
    val message: String
)

/**
 * Downloads only a normalized MalwareBazaar APK hash feed.
 * MalwareBazaar Auth-Key is used by the repository workflow, never shipped in Çeri.
 */
object AndroidApkThreatFeedUpdater {
    const val SOURCE_NAME = "MalwareBazaar Community API (abuse.ch)"
    const val FEED_URL =
        "https://raw.githubusercontent.com/darkcarnica/CepKalkanAndroid/ceri-threat-feed/threat-feed/android-apk-sha256.txt"

    @Throws(IOException::class)
    fun update(context: Context): AndroidApkThreatFeedUpdateResult {
        val text = HttpsTextFeedDownloader.downloadText(
            rawUrl = FEED_URL,
            userAgent = "Ceri-Android-APK-Threat-Database/1.0",
            sourceLabel = "Android APK zararlı yazılım kaynağı",
            unsafeUrlMessage = "Android APK tehdit kaynağının adresi güvenli değil.",
            tooLargeMessage = "Android APK tehdit listesi boyut sınırını aştı."
        )
        val count = ThreatHashStore.replaceAndroidApkOnline(context.filesDir, text)
        return AndroidApkThreatFeedUpdateResult(
            importedSha256Count = count,
            message = "$SOURCE_NAME kaynağından son $count APK SHA-256 göstergesi güncellendi (API sorgusu en fazla 1.000 son kayıt döndürür)."
        )
    }
}
