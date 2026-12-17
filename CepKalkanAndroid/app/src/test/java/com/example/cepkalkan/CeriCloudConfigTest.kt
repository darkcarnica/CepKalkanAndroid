package com.example.cepkalkan

import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Test
import java.net.URL

class CeriCloudConfigTest {
    @Test
    fun productionEndpointsUseHttpsAndExpectedHost() {
        val search = URL(CeriCloudConfig.SEARCH_URL)
        val health = URL(CeriCloudConfig.HEALTH_URL)

        assertEquals("https", search.protocol)
        assertEquals("https", health.protocol)
        assertEquals("darkcarnica-cepkalkanceri.hf.space", search.host)
        assertEquals("darkcarnica-cepkalkanceri.hf.space", health.host)
        assertEquals("/search", search.path)
        assertEquals("/health", health.path)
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
