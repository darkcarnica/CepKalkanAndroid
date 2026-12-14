package com.example.cepkalkan

import org.junit.Assert.assertEquals
import org.junit.Assert.assertTrue
import org.junit.Test

class UrlSafetyTest {
    @Test
    fun addsHttpsToBareDomain() {
        assertEquals("https://example.com/", UrlSafety.canonicalize("example.com"))
    }

    @Test
    fun preservesExplicitPortWhenCanonicalizing() {
        assertEquals("https://example.com:8443/login", UrlSafety.canonicalize("https://example.com:8443/login"))
    }

    @Test
    fun detectsShortenerAndHttp() {
        val warnings = UrlSafety.warnings("http://bit.ly/path")
        assertTrue(warnings.any { it.contains("HTTP") })
        assertTrue(warnings.any { it.contains("kısaltma") })
    }

    @Test
    fun webRiskReportShowsMatchedThreatTypes() {
        val report = UrlCheckResult(
            url = "https://malware.example/",
            threatTypes = listOf("MALWARE", "SOCIAL_ENGINEERING"),
            localWarnings = emptyList()
        ).report()
        assertTrue(report.contains("MALWARE, SOCIAL_ENGINEERING"))
    }

    @Test(expected = IllegalArgumentException::class)
    fun rejectsEmbeddedCredentials() {
        UrlSafety.canonicalize("https://user:password@example.com")
    }
}
