package com.example.cepkalkan

import java.io.ByteArrayOutputStream
import java.io.IOException
import java.net.HttpURLConnection
import java.net.URL
import javax.net.ssl.HttpsURLConnection

/**
 * Shared transport for the public text threat feeds.
 *
 * Feed-specific parsing and freshness checks stay in their own updater; this
 * helper keeps HTTPS, host pinning, redirect policy, timeouts and byte limits
 * identical for both feeds.
 */
internal object HttpsTextFeedDownloader {
    private const val ALLOWED_HOST = "raw.githubusercontent.com"
    private const val MAX_DOWNLOAD_BYTES = 2_097_152
    private const val CONNECT_TIMEOUT_MS = 8_000
    private const val READ_TIMEOUT_MS = 12_000

    internal fun validateFeedUrl(rawUrl: String, unsafeUrlMessage: String): URL {
        val url = URL(rawUrl)
        require(
            url.protocol.equals("https", ignoreCase = true) &&
                url.host.equals(ALLOWED_HOST, ignoreCase = true) &&
                (url.port == -1 || url.port == 443) &&
                url.userInfo == null
        ) { unsafeUrlMessage }
        return url
    }

    fun downloadText(
        rawUrl: String,
        userAgent: String,
        sourceLabel: String,
        unsafeUrlMessage: String,
        tooLargeMessage: String
    ): String {
        val url = validateFeedUrl(rawUrl, unsafeUrlMessage)
        val connection = (url.openConnection() as? HttpsURLConnection)
            ?: throw IOException("Güvenli HTTPS bağlantısı kurulamadı.")
        connection.connectTimeout = CONNECT_TIMEOUT_MS
        connection.readTimeout = READ_TIMEOUT_MS
        connection.requestMethod = "GET"
        connection.instanceFollowRedirects = false
        connection.setRequestProperty("Accept", "text/plain")
        connection.setRequestProperty("User-Agent", userAgent)

        try {
            val response = connection.responseCode
            if (response != HttpURLConnection.HTTP_OK) {
                throw IOException("$sourceLabel HTTP $response yanıtı verdi.")
            }
            if (connection.contentLengthLong > MAX_DOWNLOAD_BYTES) {
                throw IOException(tooLargeMessage)
            }

            return connection.inputStream.use { input ->
                val output = ByteArrayOutputStream()
                val buffer = ByteArray(8_192)
                var total = 0
                while (true) {
                    val count = input.read(buffer)
                    if (count < 0) break
                    total += count
                    if (total > MAX_DOWNLOAD_BYTES) {
                        throw IOException(tooLargeMessage)
                    }
                    output.write(buffer, 0, count)
                }
                String(output.toByteArray(), Charsets.UTF_8)
            }
        } finally {
            connection.disconnect()
        }
    }
}
