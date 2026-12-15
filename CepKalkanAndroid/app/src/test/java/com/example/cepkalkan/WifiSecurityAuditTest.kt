package com.example.cepkalkan

import org.junit.Assert.assertEquals
import org.junit.Assert.assertTrue
import org.junit.Test

class WifiSecurityAuditTest {
    @Test
    fun mapsAndroidSecurityTypesWithoutInventingWpa2() {
        assertEquals("Açık ağ", WifiSecurityAudit.encryptionName(0))
        assertEquals("WEP", WifiSecurityAudit.encryptionName(1))
        assertTrue(WifiSecurityAudit.encryptionName(2).startsWith("PSK"))
        assertEquals("EAP (kurumsal ağ)", WifiSecurityAudit.encryptionName(3))
        assertEquals("SAE (WPA3-Personal)", WifiSecurityAudit.encryptionName(4))
        assertEquals("WPA3-Enterprise (192-bit)", WifiSecurityAudit.encryptionName(5))
        assertEquals("Enhanced Open (OWE)", WifiSecurityAudit.encryptionName(6))
        assertEquals("WPA3-Enterprise", WifiSecurityAudit.encryptionName(9))
        assertEquals("Passpoint R3", WifiSecurityAudit.encryptionName(12))
        assertEquals("DPP (Wi-Fi Easy Connect)", WifiSecurityAudit.encryptionName(13))
    }

    @Test
    fun marksOpenAndWepHighRiskAndPskCaution() {
        val openDetails = mutableListOf<String>()
        assertEquals(WifiRisk.HIGH, WifiSecurityAudit.riskFor("Açık ağ", true, false, openDetails))

        val wepDetails = mutableListOf<String>()
        assertEquals(WifiRisk.HIGH, WifiSecurityAudit.riskFor("WEP", true, false, wepDetails))

        val pskDetails = mutableListOf<String>()
        assertEquals(
            WifiRisk.CAUTION,
            WifiSecurityAudit.riskFor("PSK (kişisel ağ; WPA sürümü ayrıştırılamıyor)", true, false, pskDetails)
        )
        assertTrue(pskDetails.isNotEmpty())
    }

    @Test
    fun captivePortalPreventsLowRiskRating() {
        val details = mutableListOf<String>()
        assertEquals(
            WifiRisk.CAUTION,
            WifiSecurityAudit.riskFor("SAE (WPA3-Personal)", true, true, details)
        )
        assertTrue(details.any { it.contains("portal") })
    }
}
