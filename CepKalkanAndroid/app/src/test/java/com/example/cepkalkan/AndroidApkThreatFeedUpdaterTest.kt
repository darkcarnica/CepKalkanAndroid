package com.example.cepkalkan

import java.io.IOException
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Test

class AndroidApkThreatFeedUpdaterTest {
    @Test
    fun successfulFirstDownloadDoesNotRetry() {
        val requestedUrls = mutableListOf<String>()

        val result = downloadAndroidApkFeedWith404Retry(
            rawUrl = AndroidApkThreatFeedUpdater.FEED_URL,
            cacheBuster = 123L
        ) { url ->
            requestedUrls += url
            "valid-feed"
        }

        assertEquals("valid-feed", result.text)
        assertFalse(result.retriedAfter404)
        assertEquals(listOf(AndroidApkThreatFeedUpdater.FEED_URL), requestedUrls)
    }

    @Test
    fun http404RetriesOnceWithUniqueCacheBustQuery() {
        val requestedUrls = mutableListOf<String>()

        val result = downloadAndroidApkFeedWith404Retry(
            rawUrl = AndroidApkThreatFeedUpdater.FEED_URL,
            cacheBuster = 456L
        ) { url ->
            requestedUrls += url
            if (requestedUrls.size == 1) {
                throw IOException("Android APK zararlı yazılım kaynağı HTTP 404 yanıtı verdi.")
            }
            "valid-feed"
        }

        assertEquals("valid-feed", result.text)
        assertTrue(result.retriedAfter404)
        assertEquals(2, requestedUrls.size)
        assertEquals(
            "${AndroidApkThreatFeedUpdater.FEED_URL}?ceri_cache_bust=456",
            requestedUrls[1]
        )
    }

    @Test
    fun non404FailureIsNotRetried() {
        val requestedUrls = mutableListOf<String>()

        val failure = runCatching {
            downloadAndroidApkFeedWith404Retry(
                rawUrl = AndroidApkThreatFeedUpdater.FEED_URL,
                cacheBuster = 789L
            ) { url ->
                requestedUrls += url
                throw IOException("Android APK source HTTP 503")
            }
        }.exceptionOrNull()

        assertTrue(failure is IOException)
        assertEquals(1, requestedUrls.size)
    }

    @Test
    fun failedCacheBustRetryDoesNotReturnPartialFeed() {
        val requestedUrls = mutableListOf<String>()

        val failure = runCatching {
            downloadAndroidApkFeedWith404Retry(
                rawUrl = AndroidApkThreatFeedUpdater.FEED_URL,
                cacheBuster = 987L
            ) { url ->
                requestedUrls += url
                throw IOException("HTTP 404")
            }
        }.exceptionOrNull()

        assertTrue(failure is IOException)
        assertTrue(failure?.message.orEmpty().contains("önbelleği aşan tekrar isteği"))
        assertEquals(2, requestedUrls.size)
    }
}
