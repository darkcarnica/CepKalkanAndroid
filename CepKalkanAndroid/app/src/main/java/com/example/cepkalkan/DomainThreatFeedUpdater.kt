package com.example.cepkalkan

import android.content.Context
import java.io.ByteArrayOutputStream
import java.net.URL
import javax.net.ssl.HttpsURLConnection

data class DomainThreatFeedUpdateResult(
    val importedDomainCount: Int,
    val message: String
)

/** Downloads only the recent high-confidence domain feed; no device data is uploaded. */
object DomainThreatFeedUpdater {
    const val SOURCE_NAME = "ThreatCluster / Public-Feeds-IOCs"
    const val FEED_URL = "https://raw.githubusercontent.com/Jam0k/Public-Feeds-IOCs/main/feeds/domains.txt"
    private const val MAX_BYTES = 2_097_152
    private const val CONNECT_TIMEOUT_MS = 8_000
    private const val READ_TIMEOUT_MS = 12_000

    fun update(context: Context): DomainThreatFeedUpdateResult {
        val url = URL(FEED_URL)
        require(url.protocol == "https" && url.host == "raw.githubusercontent.com") {
            "Alan adı kaynağı güvenli değil."
        }
        val connection = url.openConnection() as? HttpsURLConnection ?: error("HTTPS bağlantısı açılamadı.")
        connection.connectTimeout = CONNECT_TIMEOUT_MS
        connection.readTimeout = READ_TIMEOUT_MS
        connection.requestMethod = "GET"
        connection.instanceFollowRedirects = false
        connection.setRequestProperty("Accept", "text/plain")
        connection.setRequestProperty("User-Agent", "Ceri-Android-Domain-Protection/1.0")
        try {
            val response = connection.responseCode
            require(response == HttpsURLConnection.HTTP_OK) { "Alan adı kaynağı HTTP ${response} yanıtı verdi." }
            require(connection.contentLengthLong <= MAX_BYTES) { "Alan adı listesi boyut sınırını aşıyor." }
            val content = connection.inputStream.use { input ->
                val output = ByteArrayOutputStream()
                val buffer = ByteArray(8192)
                var total = 0
                while (true) {
                    val count = input.read(buffer)
                    if (count < 0) break
                    total += count
                    require(total <= MAX_BYTES) { "Alan adı listesi boyut sınırını aştı." }
                    output.write(buffer, 0, count)
                }
                String(output.toByteArray(), Charsets.UTF_8)
            }
            val count = DomainBlocklist.replaceOnline(context, content)
            return DomainThreatFeedUpdateResult(
                count,
                "$SOURCE_NAME kaynağından ${count} güncel alan adı eklendi."
            )
        } finally {
            connection.disconnect()
        }
    }
}
