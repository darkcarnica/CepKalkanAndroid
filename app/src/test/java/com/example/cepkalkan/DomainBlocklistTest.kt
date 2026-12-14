package com.example.cepkalkan

import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Test

class DomainBlocklistTest {
    @Test
    fun blocksExactAndChildDomains() {
        val entries = setOf("malware.example", "phishing.test")
        assertTrue(DomainBlocklist.isDomainBlocked("malware.example", entries))
        assertTrue(DomainBlocklist.isDomainBlocked("cdn.malware.example", entries))
        assertTrue(DomainBlocklist.isDomainBlocked("login.phishing.test", entries))
        assertFalse(DomainBlocklist.isDomainBlocked("safe.example", entries))
    }

    @Test
    fun doesNotMatchMerelySimilarSuffix() {
        assertFalse(DomainBlocklist.isDomainBlocked("notmalware.example", setOf("malware.example")))
    }
}
