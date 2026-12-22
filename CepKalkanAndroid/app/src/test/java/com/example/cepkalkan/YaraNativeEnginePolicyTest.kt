package com.example.cepkalkan

import org.junit.Assert.assertTrue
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
}
