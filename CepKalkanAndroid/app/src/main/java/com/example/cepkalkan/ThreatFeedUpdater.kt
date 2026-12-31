package com.example.cepkalkan

import android.content.Context
import java.io.IOException

data class ThreatFeedUpdateResult(
    val importedSha256Count: Int,
    val message: String
)

/** Downloads and validates a public SHA-256 threat feed without sending device data anywhere. */
object ThreatFeedUpdater {
    const val SOURCE_NAME = "ThreatCluster / Public-Feeds-IOCs (general IOC; not Android-APK-specific)"
    const val FEED_URL =
        "https://raw.githubusercontent.com/Jam0k/Public-Feeds-IOCs/main/feeds/hashes.txt"

    @Throws(IOException::class)
    fun update(context: Context): ThreatFeedUpdateResult {
        val text = HttpsTextFeedDownloader.downloadText(
            rawUrl = FEED_URL,
            userAgent = "Ceri-Android-Threat-Database/1.0",
            sourceLabel = "Tehdit kaynağı",
            unsafeUrlMessage = "Tehdit kaynağının adresi güvenli değil.",
            tooLargeMessage = "Tehdit veri tabanı boyut sınırını aştı."
        )
        val count = ThreatHashStore.replaceOnline(context.filesDir, text)
        return ThreatFeedUpdateResult(
            importedSha256Count = count,
            message = "$SOURCE_NAME kaynağından $count SHA-256 imzası güncellendi."
        )
    }
}
