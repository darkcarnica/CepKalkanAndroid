package com.example.cepkalkan

import org.junit.Assert.assertTrue
import org.junit.Assert.assertFalse
import java.util.Base64
import org.junit.Test

class YaraNativeEnginePolicyTest {
    private val mib = 1024L * 1024L

    @Test
    fun lowResourceProfileSkipsOnlyYaraForCandidatesOver64MiB() {
        assertTrue(YaraNativeEngine.isWithinYaraSizeLimit(64L * mib, lowResourceMode = true))
        assertTrue(!YaraNativeEngine.isWithinYaraSizeLimit(64L * mib + 1L, lowResourceMode = true))
    }

    @Test
    fun largeApkArchivesUseBoundedEntryScanningInsteadOfBeingSkippedByFileSize() {
        assertTrue(!YaraNativeEngine.shouldSkipYaraBySize("apk", 64L * mib + 1L, lowResourceMode = true))
        assertTrue(!YaraNativeEngine.shouldSkipYaraBySize("apks", 256L * mib + 1L, lowResourceMode = false))
        assertTrue(YaraNativeEngine.shouldSkipYaraBySize("exe", 64L * mib + 1L, lowResourceMode = true))
    }

    @Test
    fun regularProfileRetains256MiBYaraLimit() {
        assertTrue(YaraNativeEngine.isWithinYaraSizeLimit(256L * mib, lowResourceMode = false))
        assertTrue(!YaraNativeEngine.isWithinYaraSizeLimit(256L * mib + 1L, lowResourceMode = false))
    }

    @Test
    fun emptyFilesAreNotYaraCandidatesBySize() {
        assertTrue(!YaraNativeEngine.isWithinYaraSizeLimit(0L, lowResourceMode = true))
    }

    @Test
    fun lowResourceArchiveEntriesMayUseTheFull64MiBYaraBudget() {
        assertTrue(YaraNativeEngine.isWithinArchiveEntrySizeLimit(32L * mib + 1L))
        assertTrue(YaraNativeEngine.isWithinArchiveEntrySizeLimit(64L * mib))
        assertFalse(YaraNativeEngine.isWithinArchiveEntrySizeLimit(64L * mib + 1L))
        // Unknown ZIP entry sizes are still streamed under the runtime byte budget.
        assertTrue(YaraNativeEngine.isWithinArchiveEntrySizeLimit(-1L))
    }

    @Test
    fun selfTestIndicatorsAreEncodedInsteadOfEmbeddedAsPlaintext() {
        val encoded = YaraNativeEngine.SELF_TEST_PAYLOAD_BASE64
        val decoded = String(Base64.getDecoder().decode(encoded), Charsets.US_ASCII)

        assertTrue(decoded.contains("EICAR-STANDARD-ANTIVIRUS-TEST-FILE"))
        assertTrue(decoded.contains("android.app.action.DEVICE_ADMIN_ENABLED"))
        assertFalse(encoded.contains("EICAR-STANDARD-ANTIVIRUS-TEST-FILE"))
        assertFalse(encoded.contains("android.app.action.DEVICE_ADMIN_ENABLED"))
    }

}
