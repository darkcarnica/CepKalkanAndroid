package com.example.cepkalkan

import android.content.Context
import java.io.ByteArrayOutputStream
import java.io.IOException
import java.net.HttpURLConnection
import java.net.URL
import javax.net.ssl.HttpsURLConnection

data class ThreatFeedUpdateResult(
    val importedSha256Count: Int,
    val message: String
)

/** Downloads and validates a public SHA-256 threat feed without sending device data anywhere. */
object ThreatFeedUpdater {
    const val SOURCE_NAME = "ThreatCluster / Public-Feeds-IOCs (general IOC; not Android-APK-specific)"
    const val FEED_URL =
        "https://raw.githubusercontent.com/Jam0k/Public-Feeds-IOCs/main/feeds/hashes.txt"

    private const val CONNECT_TIMEOUT_MS = 8_000
    private const val READ_TIMEOUT_MS = 12_000
    private const val MAX_DOWNLOAD_BYTES = 2_097_152

    @Throws(IOException::class)
    fun update(context: Context): ThreatFeedUpdateResult {
        val url = URL(FEED_URL)
        require(url.protocol == "https" && url.host == "raw.githubusercontent.com") {
            "Tehdit kaynağının adresi güvenli değil."
        }

        val connection = (url.openConnection() as? HttpsURLConnection)
            ?: error("Güvenli HTTPS bağlantısı kurulamadı.")
        connection.connectTimeout = CONNECT_TIMEOUT_MS
        connection.readTimeout = READ_TIMEOUT_MS
        connection.requestMethod = "GET"
        connection.instanceFollowRedirects = false
        connection.setRequestProperty("Accept", "text/plain")
        connection.setRequestProperty("User-Agent", "Ceri-Android-Threat-Database/1.0")

        try {
            val response = connection.responseCode
            if (response != HttpURLConnection.HTTP_OK) {
                throw IOException("Tehdit kaynağı HTTP $response yanıtı verdi.")
            }
            val contentLength = connection.contentLengthLong
            if (contentLength > MAX_DOWNLOAD_BYTES) {
                throw IOException("Tehdit veri tabanı beklenenden büyük; indirme reddedildi.")
            }

            val bytes = connection.inputStream.use { input ->
                val output = ByteArrayOutputStream()
                val buffer = ByteArray(8192)
                var total = 0
                while (true) {
                    val count = input.read(buffer)
                    if (count < 0) break
                    total += count
                    if (total > MAX_DOWNLOAD_BYTES) {
                        throw IOException("Tehdit veri tabanı boyut sınırını aştı.")
                    }
                    output.write(buffer, 0, count)
                }
                output.toByteArray()
            }

            val text = String(bytes, Charsets.UTF_8)
            val count = ThreatHashStore.replaceOnline(context.filesDir, text)
            return ThreatFeedUpdateResult(
                importedSha256Count = count,
                message = "$SOURCE_NAME kaynağından $count SHA-256 imzası güncellendi."
            )
        } finally {
            connection.disconnect()
        }
    }
}
