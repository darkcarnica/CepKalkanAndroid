package com.example.cepkalkan

import org.junit.Assert.assertEquals
import org.junit.Assert.assertTrue
import org.junit.Test

class ScanTuningTest {
    private val gib = 1024L * 1024L * 1024L
    private val mib = 1024L * 1024L

    @Test
    fun usesAllCoresWhenMemoryAllows() {
        // 2-GiB class devices are intentionally conservative even with free RAM.
        assertEquals(1, ScanTuning.workerCount(4, 2 * gib, 1024 * mib))
        // 4-GiB devices retain adaptive multi-core operation.
        assertEquals(4, ScanTuning.workerCount(4, 4 * gib, 1024 * mib))
        // The target eight-core, 8-GiB class device should use all cores when
        // at least 384 MiB is available (48 MiB reserved per worker).
        assertEquals(8, ScanTuning.workerCount(8, 8 * gib, 512 * mib))
        assertEquals(8, ScanTuning.workerCount(8, 8 * gib, 384 * mib))
        assertEquals(8, ScanTuning.workerCount(8, 8 * gib, 2 * gib))
        assertEquals(12, ScanTuning.workerCount(12, 12 * gib, 2 * gib))
    }

    @Test
    fun adaptsWorkerCountToAvailableMemoryAndDeviceConditions() {
        // Below the 128-MiB critical-memory threshold, production code
        // intentionally falls back to one worker instead of risking OOM.
        assertEquals(1, ScanTuning.workerCount(8, 8 * gib, 100 * mib))
        assertEquals(1, ScanTuning.workerCount(8, 8 * gib, 100 * mib, lowMemory = true))
        assertEquals(1, ScanTuning.workerCount(8, 8 * gib, 1024 * mib, thermalStatus = 3))
        assertEquals(7, ScanTuning.workerCount(8, 8 * gib, 1024 * mib, thermalStatus = 2))
        assertEquals(4, ScanTuning.workerCount(8, 8 * gib, 1024 * mib, powerSaveMode = true))
    }

    @Test
    fun singleCoreAndCriticalMemoryRemainSafe() {
        assertEquals(1, ScanTuning.workerCount(1, 2 * gib, gib))
        assertEquals(1, ScanTuning.workerCount(8, 8 * gib, 127 * mib))
        assertEquals(2, ScanTuning.workerCount(8, 8 * gib, 128 * mib))
    }

    @Test
    fun lowRamPhonesUseOneWorkerEvenWhenFreeMemoryIsHigh() {
        assertTrue(ScanTuning.isLowResourceDevice(2 * gib))
        assertTrue(ScanTuning.isLowResourceDevice(3 * gib))
        assertTrue(ScanTuning.isLowResourceDevice(4 * gib, lowRamDevice = true))
        assertEquals(1, ScanTuning.workerCount(4, 2 * gib, 1536 * mib))
        assertEquals(1, ScanTuning.workerCount(4, 3 * gib, 2 * gib))
        assertEquals(1, ScanTuning.workerCount(4, 4 * gib, 2 * gib, lowRamDevice = true))
    }

    @Test
    fun lowRamPhonesUseSmallReusableHashBuffer() {
        assertEquals(4 * mib.toInt(), ScanTuning.hashBufferSizeBytes(1024 * mib, 1, lowResourceDevice = true))
    }

    @Test
    fun buffersScaleWithMemoryAndWorkerCount() {
        assertEquals(32 * mib.toInt(), ScanTuning.hashBufferSizeBytes(512 * mib, 4))
        assertEquals(16 * mib.toInt(), ScanTuning.hashBufferSizeBytes(64 * mib, 4))
        assertTrue(ScanTuning.hashBufferSizeBytes(512 * mib, 8) <= 32 * mib)
    }
}
