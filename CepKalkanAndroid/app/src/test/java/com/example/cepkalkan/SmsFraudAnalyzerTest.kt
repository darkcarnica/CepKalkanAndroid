package com.example.cepkalkan

import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Test

class SmsFraudAnalyzerTest {
    @Test
    fun ordinaryMessageDoesNotTriggerWarning() {
        assertFalse(SmsFraudAnalyzer.assess("Yarın saat 10'da görüşürüz.").suspicious)
    }

    @Test
    fun urgentLinkAndPasswordRequestTriggersWarning() {
        val result = SmsFraudAnalyzer.assess("Acil! Hesabınız kapanacak, şifrenizi doğrulayın: https://example.test")
        assertTrue(result.suspicious)
        assertTrue(result.reasons.size >= 3)
    }
}
