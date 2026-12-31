package com.example.cepkalkan

import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Test

class ThreatAlertOverlayPolicyTest {
    @Test
    fun overlayRequiresExplicitOptInAndConfirmedThreat() {
        assertTrue(
            ThreatAlertOverlayPolicy.shouldShow(
                userEnabled = true,
                systemPermissionGranted = true,
                screenInteractive = true,
                deviceLocked = false,
                confirmedThreat = true
            )
        )
        assertFalse(
            ThreatAlertOverlayPolicy.shouldShow(
                userEnabled = true,
                systemPermissionGranted = true,
                screenInteractive = true,
                deviceLocked = false,
                confirmedThreat = false
            )
        )
    }

    @Test
    fun overlayRequiresSystemPermissionAndUnlockedInteractiveScreen() {
        val base = mapOf(
            "userEnabled" to true,
            "systemPermissionGranted" to true,
            "screenInteractive" to true,
            "deviceLocked" to false,
            "confirmedThreat" to true
        )
        assertFalse(
            ThreatAlertOverlayPolicy.shouldShow(
                userEnabled = false,
                systemPermissionGranted = base.getValue("systemPermissionGranted"),
                screenInteractive = base.getValue("screenInteractive"),
                deviceLocked = false,
                confirmedThreat = true
            )
        )
        assertFalse(
            ThreatAlertOverlayPolicy.shouldShow(
                userEnabled = true,
                systemPermissionGranted = false,
                screenInteractive = true,
                deviceLocked = false,
                confirmedThreat = true
            )
        )
        assertFalse(
            ThreatAlertOverlayPolicy.shouldShow(
                userEnabled = true,
                systemPermissionGranted = true,
                screenInteractive = false,
                deviceLocked = false,
                confirmedThreat = true
            )
        )
        assertFalse(
            ThreatAlertOverlayPolicy.shouldShow(
                userEnabled = true,
                systemPermissionGranted = true,
                screenInteractive = true,
                deviceLocked = true,
                confirmedThreat = true
            )
        )
    }
}
