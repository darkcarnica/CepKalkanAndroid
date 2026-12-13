package com.example.cepkalkan

import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Test

class ScanNotificationPolicyTest {
    @Test
    fun noAlertForOrdinaryExtensionReviewAlone() {
        assertFalse(ScanNotificationPolicy.shouldNotify(0, 0, 0))
    }

    @Test
    fun alertForKnownHashMatch() {
        assertTrue(ScanNotificationPolicy.shouldNotify(1, 0, 0))
    }

    @Test
    fun alertForSuspiciousApkOrYaraMatchWithoutKnownHash() {
        assertTrue(ScanNotificationPolicy.shouldNotify(0, 1, 0))
        assertTrue(ScanNotificationPolicy.shouldNotify(0, 0, 1))
    }
}
