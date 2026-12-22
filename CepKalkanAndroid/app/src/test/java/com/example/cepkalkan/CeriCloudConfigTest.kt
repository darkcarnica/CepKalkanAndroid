package com.example.cepkalkan

import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Test
import java.net.URL

class CeriCloudConfigTest {
    @Test
    fun endpointsUseHttpsAndTheCorrectBuildVariantHost() {
        val search = URL(CeriCloudConfig.SEARCH_URL)
        val health = URL(CeriCloudConfig.HEALTH_URL)
        val expectedHost = if (CeriCloudConfig.PRIVATE_SPACE_REQUIRES_HF_AUTH) {
            "darkcarnica-cepkalkanceri-staging.hf.space"
        } else {
            "darkcarnica-cepkalkanceri.hf.space"
        }

        assertEquals("https", search.protocol)
        assertEquals("https", health.protocol)
        assertEquals(expectedHost, search.host)
        assertEquals(expectedHost, health.host)
        assertEquals("/search", search.path)
        assertEquals("/health", health.path)
    }

    @Test
    fun privateSpaceTokenValidationAcceptsOnlyHuggingFaceTokenShape() {
        assertTrue(CeriCloudConfig.isValidPrivateSpaceToken("hf_" + "a".repeat(32)))
        assertFalse(CeriCloudConfig.isValidPrivateSpaceToken(""))
        assertFalse(CeriCloudConfig.isValidPrivateSpaceToken("not-a-token"))
        assertFalse(CeriCloudConfig.isValidPrivateSpaceToken("hf_short"))
        assertFalse(CeriCloudConfig.isValidPrivateSpaceToken("hf_" + "a".repeat(30) + " with-space"))
        assertFalse(CeriCloudConfig.isValidPrivateSpaceToken("hf_" + "a".repeat(30) + "ı"))
    }

    @Test
    fun apiKeyValidationRejectsBlankShortWhitespaceAndNonAsciiValues() {
        assertFalse(CeriCloudConfig.isValidApiKey(""))
        assertFalse(CeriCloudConfig.isValidApiKey("too-short"))
        assertFalse(CeriCloudConfig.isValidApiKey("12345678901234567890 with-space"))
        assertFalse(CeriCloudConfig.isValidApiKey("1234567890123456789ı"))
        assertFalse(CeriCloudConfig.isValidApiKey("12345678901234567890+/="))
        assertTrue(CeriCloudConfig.isValidApiKey("a".repeat(32)))
        assertTrue(CeriCloudConfig.isValidApiKey("A9_z".repeat(8)))
    }
}
