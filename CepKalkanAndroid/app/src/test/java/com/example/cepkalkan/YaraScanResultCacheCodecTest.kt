package com.example.cepkalkan

import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Test

class YaraScanResultCacheCodecTest {
    @Test
    fun roundTripPreservesRawRuleMatchesAndEmbeddedThreatHashes() {
        val original = YaraScanResult(
            matches = listOf(
                YaraRuleMatch("Rule|with\nseparators", "review", "classes.dex"),
                YaraRuleMatch("Critical_Rule", "critical")
            ),
            skippedReason = "coverage note: şifreli içerik",
            knownHashMatches = listOf(
                YaraEmbeddedHashMatch("assets/payload.bin", "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef")
            )
        )

        assertEquals(original, YaraScanResultCacheCodec.decode(YaraScanResultCacheCodec.encode(original)))
    }

    @Test
    fun roundTripPreservesEmptyAndNullOptionalFields() {
        val original = YaraScanResult(matches = emptyList())
        assertEquals(original, YaraScanResultCacheCodec.decode(YaraScanResultCacheCodec.encode(original)))
    }

    @Test
    fun damagedOrUnknownPayloadIsACacheMiss() {
        assertNull(YaraScanResultCacheCodec.decode("old-format"))
        assertNull(YaraScanResultCacheCodec.decode("CERI_YARA_CACHE_V1\nM|zz|00|~"))
    }

    @Test
    fun completeReviewSignalsCanBeCachedWithoutBecomingThreatVerdicts() {
        val result = YaraScanResult(
            matches = listOf(YaraRuleMatch("Needs_Review", "review"))
        )
        assertTrue(YaraScanResultCacheCodec.isCacheable(result))
        assertEquals(result, YaraScanResultCacheCodec.decode(YaraScanResultCacheCodec.encodeForCache(result)!!))
    }

    @Test
    fun skippedCoverageNotesAreNeverCachedEvenWithoutTheIncompleteFlag() {
        val result = YaraScanResult(emptyList(), skippedReason = "some content was skipped")
        assertFalse(YaraScanResultCacheCodec.isCacheable(result))
        assertNull(YaraScanResultCacheCodec.encodeForCache(result))
    }

    @Test
    fun deterministicLowResourceQuickPartialCanBeCachedWithoutBecomingClean() {
        val result = YaraScanResult(
            matches = listOf(YaraRuleMatch("Needs_Review", "review")),
            skippedReason = "YARA-X KISMİ KAPSAM: hızlı modda statik kaynaklar YARA-X'e alınmadı.",
            coverageIncomplete = true,
            cacheablePartial = true
        )
        assertTrue(YaraScanResultCacheCodec.isCacheable(result))
        val restored = YaraScanResultCacheCodec.decode(
            YaraScanResultCacheCodec.encodeForCache(result)!!
        )
        assertEquals(result, restored)
        assertTrue(restored!!.coverageIncomplete)
        assertTrue(restored.cacheablePartial)
    }

    @Test
    fun otherIncompleteResultsRemainUncacheable() {
        val error = YaraScanResult(emptyList(), error = "read error")
        val unexplainedPartial = YaraScanResult(
            emptyList(),
            skippedReason = "some other content was skipped",
            coverageIncomplete = true
        )
        assertFalse(YaraScanResultCacheCodec.isCacheable(error))
        assertFalse(YaraScanResultCacheCodec.isCacheable(unexplainedPartial))
        assertNull(YaraScanResultCacheCodec.encodeForCache(error))
        assertNull(YaraScanResultCacheCodec.encodeForCache(unexplainedPartial))
    }

    @Test
    fun incompleteAndFailedResultsAreNeverPersistedAsReusableCacheEntries() {
        assertTrue(YaraScanResultCacheCodec.isCacheable(YaraScanResult(emptyList())))
        assertFalse(YaraScanResultCacheCodec.isCacheable(YaraScanResult(emptyList(), error = "timeout")))
        assertFalse(YaraScanResultCacheCodec.isCacheable(YaraScanResult(emptyList(), coverageIncomplete = true)))
        assertNull(YaraScanResultCacheCodec.encodeForCache(YaraScanResult(emptyList(), error = "timeout")))
    }
}
