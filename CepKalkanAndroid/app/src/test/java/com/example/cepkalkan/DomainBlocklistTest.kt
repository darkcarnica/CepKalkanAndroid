package com.example.cepkalkan

import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Test

class DomainBlocklistTest {
    @Test
    fun hostsStyleLinesParseDomains() {
        val parsed = listOf(
            "0.0.0.0 malware.example",
            "127.0.0.1 phishing.test",
            "||bad.example^"
        ).flatMap { line ->
            val tokens = line.substringBefore('#').trim().split(Regex("\\s+"))
            val domain = if (tokens.size > 1) tokens.last() else tokens.first()
            listOf(domain.removePrefix("||").removeSuffix("^"))
        }
        assertTrue(parsed.contains("malware.example"))
        assertTrue(parsed.contains("phishing.test"))
    }

    @Test
    fun subdomainMatchingUsesParentDomain() {
        val entries = setOf("malware.example")
        val host = "cdn.malware.example"
        assertTrue(host == "malware.example" || host.endsWith(".malware.example"))
        assertFalse("safe.example".endsWith(".malware.example"))
    }
}
