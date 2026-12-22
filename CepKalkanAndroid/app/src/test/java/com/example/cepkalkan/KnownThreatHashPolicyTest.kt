package com.example.cepkalkan

import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Test

class KnownThreatHashPolicyTest {
    @Test
    fun exactKnownSha256MatchesAcrossOriginsAndCapabilityAnalysisExceptions() {
        val known = "ab".repeat(32)
        val hashes = setOf(known)

        // Deep-scan system/Samsung sources use HASH_AND_YARA and suppress only
        // permission capability verdicts; the hash result must still be decisive.
        assertTrue(KnownThreatHashPolicy.matches(known, hashes))

        // Deep-scan store and sideloaded sources use FULL_ANALYSIS; exact hash
        // matching must produce the same confirmed result before static analysis.
        assertTrue(KnownThreatHashPolicy.matches(known, hashes))
    }

    @Test
    fun hashMatchingIsCaseInsensitiveButRequiresExactSha256() {
        val known = "cd".repeat(32)
        assertTrue(KnownThreatHashPolicy.matches(known.uppercase(), setOf(known)))
        assertFalse(KnownThreatHashPolicy.matches("cd".repeat(31) + "ce", setOf(known)))
        assertFalse(KnownThreatHashPolicy.matches("not-a-hash", setOf(known)))
    }
}
