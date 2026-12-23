package com.example.cepkalkan

import android.content.Context
import java.io.IOException

data class AndroidApkThreatFeedUpdateResult(
    val importedSha256Count: Int,
    val message: String
)

internal data class AndroidApkFeedDownload(
    val text: String,
    val retriedAfter404: Boolean
)

/**
 * A raw.githubusercontent.com edge can temporarily retain a negative (404)
 * cache entry after a data-only branch is created or updated. Retry only that
 * case with a unique query parameter; never replace the last-good feed unless
 * a complete successful response is returned.
 */
internal fun downloadAndroidApkFeedWith404Retry(
    rawUrl: String,
    cacheBuster: Long,
    download: (String) -> String
): AndroidApkFeedDownload {
    try {
        return AndroidApkFeedDownload(
            text = download(rawUrl),
            retriedAfter404 = false
        )
    } catch (firstFailure: IOException) {
        if (!firstFailure.message.orEmpty().contains("HTTP 404")) {
            throw firstFailure
        }

        val separator = if ('?' in rawUrl) '&' else '?'
        val retryUrl = "${rawUrl}${separator}ceri_cache_bust=$cacheBuster"
        return try {
            AndroidApkFeedDownload(
                text = download(retryUrl),
                retriedAfter404 = true
            )
        } catch (retryFailure: IOException) {
            retryFailure.addSuppressed(firstFailure)
            throw IOException(
                "Android APK tehdit kaynağı ilk istekte HTTP 404 verdi; " +
                    "önbelleği aşan tekrar isteği de başarısız oldu: ${retryFailure.message}",
                retryFailure
            )
        }
    }
}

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
        val download = downloadAndroidApkFeedWith404Retry(
            rawUrl = FEED_URL,
            cacheBuster = System.currentTimeMillis()
        ) { requestUrl ->
            HttpsTextFeedDownloader.downloadText(
                rawUrl = requestUrl,
                userAgent = "Ceri-Android-APK-Threat-Database/1.0",
                sourceLabel = "Android APK zararlı yazılım kaynağı",
                unsafeUrlMessage = "Android APK tehdit kaynağının adresi güvenli değil.",
                tooLargeMessage = "Android APK tehdit listesi boyut sınırını aştı."
            )
        }

        // replaceAndroidApkOnline is deliberately reached only after a full
        // successful download. A failed first request and failed retry leave
        // the previous valid database untouched.
        val count = ThreatHashStore.replaceAndroidApkOnline(context.filesDir, download.text)
        val retryNote = if (download.retriedAfter404) {
            " (HTTP 404 sonrası önbelleksiz tekrar denemesi başarılı.)"
        } else {
            ""
        }
        return AndroidApkThreatFeedUpdateResult(
            importedSha256Count = count,
            message = "$SOURCE_NAME kaynağından son $count APK SHA-256 göstergesi güncellendi " +
                "(API sorgusu en fazla 1.000 son kayıt döndürür).$retryNote"
        )
    }
}
