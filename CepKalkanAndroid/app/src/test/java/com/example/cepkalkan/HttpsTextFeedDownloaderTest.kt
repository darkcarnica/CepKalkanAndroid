package com.example.cepkalkan

import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Test

class HttpsTextFeedDownloaderTest {
    @Test
    fun acceptsOnlyPinnedHttpsFeedHost() {
        val url = HttpsTextFeedDownloader.validateFeedUrl(
            "https://raw.githubusercontent.com/example/feed/main/hashes.txt",
            "unsafe"
        )

        assertEquals("https", url.protocol)
        assertEquals("raw.githubusercontent.com", url.host)
    }

    @Test
    fun rejectsPlainHttp() {
        assertRejected("http://raw.githubusercontent.com/example/feed.txt")
    }

    @Test
    fun rejectsUnpinnedHost() {
        assertRejected("https://example.com/feed.txt")
    }

    @Test
    fun rejectsLookalikeHost() {
        assertRejected("https://raw.githubusercontent.com.attacker.example/feed.txt")
    }

    @Test
    fun rejectsNonStandardPort() {
        assertRejected("https://raw.githubusercontent.com:8443/example/feed.txt")
    }

    @Test
    fun rejectsEmbeddedCredentials() {
        assertRejected("https://user@raw.githubusercontent.com/example/feed.txt")
    }

    private fun assertRejected(url: String) {
        val result = runCatching {
            HttpsTextFeedDownloader.validateFeedUrl(url, "unsafe")
        }
        assertFalse("Expected URL to be rejected: $url", result.isSuccess)
    }
}
