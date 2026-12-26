package com.example.cepkalkan

import org.junit.Assert.assertEquals
import org.junit.Assert.assertTrue
import org.junit.Test

class AppRiskPolicyTest {
    @Test
    fun ordinaryCameraAndMicrophonePermissionsAreNotEnoughToFlagAnApp() {
        val result = AppRiskPolicy.assess(
            AppRiskSignals(
                requestedPermissions = setOf(
                    "android.permission.CAMERA",
                    "android.permission.RECORD_AUDIO"
                ),
                hasAccessibilityService = false
            )
        )
        assertEquals(AppRiskLevel.CLEAR, result.level)
        assertEquals(2, result.score)
    }

    @Test
    fun ordinarySmsClientPermissionsAloneDoNotBecomeMalwareVerdict() {
        val result = AppRiskPolicy.assess(
            AppRiskSignals(
                requestedPermissions = setOf(
                    "android.permission.READ_SMS",
                    "android.permission.RECEIVE_SMS",
                    "android.permission.SEND_SMS",
                    "android.permission.RECEIVE_BOOT_COMPLETED"
                ),
                hasAccessibilityService = false
            )
        )
        assertEquals(AppRiskLevel.CLEAR, result.level)
        assertEquals(3, result.score)
    }

    @Test
    fun smsAndAccessibilityCombinationIsHighRisk() {
        val result = AppRiskPolicy.assess(
            AppRiskSignals(
                requestedPermissions = setOf("android.permission.READ_SMS"),
                hasAccessibilityService = true
            )
        )
        assertEquals(AppRiskLevel.HIGH, result.level)
        assertTrue(result.reasons.size >= 2)
    }

    @Test
    fun smsAndOverlayCombinationRequiresReview() {
        val result = AppRiskPolicy.assess(
            AppRiskSignals(
                requestedPermissions = setOf(
                    "android.permission.SEND_SMS",
                    "android.permission.SYSTEM_ALERT_WINDOW"
                ),
                hasAccessibilityService = false
            )
        )
        assertEquals(AppRiskLevel.REVIEW, result.level)
    }

    @Test
    fun smsCallLogAndOverlayCombinationWithoutAccessibilityIsHighRisk() {
        val result = AppRiskPolicy.assess(
            AppRiskSignals(
                requestedPermissions = setOf(
                    "android.permission.READ_SMS",
                    "android.permission.READ_CALL_LOG",
                    "android.permission.SYSTEM_ALERT_WINDOW"
                ),
                hasAccessibilityService = false
            )
        )
        assertEquals(AppRiskLevel.HIGH, result.level)
    }

    @Test
    fun smsAndCallLogWithoutOverlayRemainReviewEvenWithOtherPrivacySignals() {
        val result = AppRiskPolicy.assess(
            AppRiskSignals(
                requestedPermissions = setOf(
                    "android.permission.READ_SMS",
                    "android.permission.READ_CALL_LOG",
                    "android.permission.REQUEST_INSTALL_PACKAGES",
                    "android.permission.READ_CONTACTS",
                    "android.permission.RECORD_AUDIO",
                    "android.permission.CAMERA",
                    "android.permission.ACCESS_FINE_LOCATION"
                ),
                hasAccessibilityService = false,
                exportedUnprotectedComponents = 8
            )
        )
        assertEquals(AppRiskLevel.REVIEW, result.level)
    }

    @Test
    fun debuggingFlagCombinedWithSensitiveCapabilityIsHighRisk() {
        val result = AppRiskPolicy.assess(
            AppRiskSignals(
                requestedPermissions = setOf("android.permission.RECEIVE_SMS"),
                hasAccessibilityService = false,
                debuggable = true
            )
        )
        assertEquals(AppRiskLevel.HIGH, result.level)
    }

    @Test
    fun oldTargetApiAloneDoesNotClaimMalware() {
        val result = AppRiskPolicy.assess(
            AppRiskSignals(
                requestedPermissions = emptySet(),
                hasAccessibilityService = false,
                targetSdkVersion = 23
            )
        )
        assertEquals(AppRiskLevel.CLEAR, result.level)
        assertEquals(2, result.score)
    }

    @Test
    fun exportedComponentsAloneDoNotClaimMalware() {
        val result = AppRiskPolicy.assess(
            AppRiskSignals(
                requestedPermissions = emptySet(),
                hasAccessibilityService = false,
                exportedUnprotectedComponents = 12
            )
        )
        assertEquals(AppRiskLevel.CLEAR, result.level)
    }

    @Test
    fun commonPrivacyPermissionsAndExportedComponentsRequireReviewNotHighRisk() {
        val result = AppRiskPolicy.assess(
            AppRiskSignals(
                requestedPermissions = setOf(
                    "android.permission.SYSTEM_ALERT_WINDOW",
                    "android.permission.RECORD_AUDIO",
                    "android.permission.CAMERA",
                    "android.permission.ACCESS_FINE_LOCATION"
                ),
                hasAccessibilityService = false,
                exportedUnprotectedComponents = 8
            )
        )
        assertEquals(AppRiskLevel.REVIEW, result.level)
        assertTrue(result.score >= 5)
    }

    @Test
    fun legitimateCapabilityPermissionMatrixNeverEscalatesToHighRisk() {
        val legitimatePatterns = listOf(
            AppRiskSignals(
                requestedPermissions = setOf(
                    "android.permission.CAMERA",
                    "android.permission.RECORD_AUDIO",
                    "android.permission.ACCESS_FINE_LOCATION"
                ),
                hasAccessibilityService = false
            ),
            AppRiskSignals(
                requestedPermissions = setOf(
                    "android.permission.READ_CONTACTS",
                    "android.permission.WRITE_CONTACTS",
                    "android.permission.INTERNET"
                ),
                hasAccessibilityService = false
            ),
            AppRiskSignals(
                requestedPermissions = setOf(
                    "android.permission.REQUEST_INSTALL_PACKAGES",
                    "android.permission.INTERNET",
                    "android.permission.CAMERA"
                ),
                hasAccessibilityService = false
            ),
            AppRiskSignals(
                requestedPermissions = setOf(
                    "android.permission.SEND_SMS",
                    "android.permission.RECEIVE_SMS",
                    "android.permission.RECEIVE_BOOT_COMPLETED"
                ),
                hasAccessibilityService = false
            ),
            AppRiskSignals(
                requestedPermissions = setOf(
                    "android.permission.CAMERA",
                    "android.permission.INTERNET"
                ),
                hasAccessibilityService = true
            )
        )

        legitimatePatterns.forEachIndexed { index, signals ->
            val result = AppRiskPolicy.assess(signals)
            assertTrue(
                "Legitimate permission pattern #$index must not become HIGH without a confirmed hash",
                result.level != AppRiskLevel.HIGH
            )
        }
    }

    @Test
    fun appWithNoRiskSignalsIsClear() {
        val result = AppRiskPolicy.assess(
            AppRiskSignals(emptySet(), hasAccessibilityService = false)
        )
        assertEquals(AppRiskLevel.CLEAR, result.level)
        assertEquals(0, result.score)
        assertTrue(result.reasons.isEmpty())
    }
}
