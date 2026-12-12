package com.example.cepkalkan

import org.junit.Assert.assertEquals
import org.junit.Assert.assertTrue
import org.junit.Test

class ApkThreatAnalyzerTest {
    @Test
    fun ordinarySinglePermissionDoesNotBecomeThreat() {
        val result = ApkThreatAnalyzer.assessDeclaredCapabilities(
            packageName = "example.camera",
            permissions = setOf("android.permission.CAMERA"),
            accessibilityService = false
        )

        assertEquals(ApkVerdict.NO_KNOWN_THREAT, result.verdict)
        assertEquals(1, result.riskScore)
    }

    @Test
    fun ordinarySensitivePermissionsAreNotEnoughOnTheirOwn() {
        val result = ApkThreatAnalyzer.assessDeclaredCapabilities(
            packageName = "example.media",
            permissions = setOf(
                "android.permission.CAMERA",
                "android.permission.RECORD_AUDIO"
            ),
            accessibilityService = false
        )

        assertEquals(ApkVerdict.NO_KNOWN_THREAT, result.verdict)
    }

    @Test
    fun multipleHighRiskCapabilitiesAreClassifiedAsSuspicious() {
        val result = ApkThreatAnalyzer.assessDeclaredCapabilities(
            packageName = "example.unknown",
            permissions = setOf(
                "android.permission.SEND_SMS",
                "android.permission.SYSTEM_ALERT_WINDOW"
            ),
            accessibilityService = false
        )

        assertEquals(ApkVerdict.SUSPICIOUS, result.verdict)
        assertEquals(5, result.riskScore)
        assertTrue(result.riskReasons.size >= 2)
    }

    @Test
    fun smsAndAccessibilityCombinationIsClassifiedAsSuspicious() {
        val result = ApkThreatAnalyzer.assessDeclaredCapabilities(
            packageName = "example.access",
            permissions = setOf("android.permission.READ_SMS"),
            accessibilityService = true
        )

        assertEquals(ApkVerdict.SUSPICIOUS, result.verdict)
    }

    @Test
    fun noPermissionsProducesNoKnownThreatRatherThanFalsePositive() {
        val result = ApkThreatAnalyzer.assessDeclaredCapabilities(
            packageName = "example.clean",
            permissions = emptySet(),
            accessibilityService = false
        )

        assertEquals(ApkVerdict.NO_KNOWN_THREAT, result.verdict)
        assertEquals(0, result.riskScore)
        assertTrue(result.riskReasons.isEmpty())
    }
}
