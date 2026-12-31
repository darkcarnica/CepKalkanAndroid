package com.example.cepkalkan

import android.content.Context

data class DomainThreatFeedUpdateResult(
    val importedDomainCount: Int,
    val message: String
)

/** Downloads only the recent high-confidence domain feed; no device data is uploaded. */
object DomainThreatFeedUpdater {
    const val SOURCE_NAME = "ThreatCluster / Public-Feeds-IOCs"
    const val FEED_URL = "https://raw.githubusercontent.com/Jam0k/Public-Feeds-IOCs/main/feeds/domains.txt"

    fun update(context: Context): DomainThreatFeedUpdateResult {
        val content = HttpsTextFeedDownloader.downloadText(
            rawUrl = FEED_URL,
            userAgent = "Ceri-Android-Domain-Protection/1.0",
            sourceLabel = "Alan adı kaynağı",
            unsafeUrlMessage = "Alan adı kaynağı güvenli değil.",
            tooLargeMessage = "Alan adı listesi boyut sınırını aşıyor."
        )
        val count = DomainBlocklist.replaceOnline(context, content)
        return DomainThreatFeedUpdateResult(
            count,
            "$SOURCE_NAME kaynağından ${count} güncel alan adı eklendi."
        )
    }
}
