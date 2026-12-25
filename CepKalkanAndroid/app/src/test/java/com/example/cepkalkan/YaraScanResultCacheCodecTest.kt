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
    fun incompleteAndFailedResultsAreNeverPersistedAsReusableCacheEntries() {
        assertTrue(YaraScanResultCacheCodec.isCacheable(YaraScanResult(emptyList())))
        assertFalse(YaraScanResultCacheCodec.isCacheable(YaraScanResult(emptyList(), error = "timeout")))
        assertFalse(YaraScanResultCacheCodec.isCacheable(YaraScanResult(emptyList(), coverageIncomplete = true)))
    }
}
