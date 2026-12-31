package com.example.cepkalkan

import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Test

class ScanNotificationPolicyTest {
    @Test
    fun onlyConfirmedHashMatchesTriggerConsumerThreatNotifications() {
        assertTrue(ScanNotificationPolicy.shouldNotify(1, suspiciousApks = 0, yaraMatches = 0))
        assertFalse(ScanNotificationPolicy.shouldNotify(0, suspiciousApks = 1, yaraMatches = 0))
        assertFalse(ScanNotificationPolicy.shouldNotify(0, suspiciousApks = 0, yaraMatches = 16))
        assertFalse(ScanNotificationPolicy.shouldNotify(0, suspiciousApks = 3, yaraMatches = 16))
    }
}
