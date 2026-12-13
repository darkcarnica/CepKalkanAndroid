package com.example.cepkalkan

import org.junit.Assert.assertEquals
import org.junit.Assert.assertTrue
import org.junit.Test

class ScanTuningTest {
    private val gib = 1024L * 1024L * 1024L
    private val mib = 1024L * 1024L

    @Test
    fun usesAllCoresWhenMemoryAllows() {
        assertEquals(4, ScanTuning.workerCount(4, 2 * gib, 1024 * mib))
        assertEquals(8, ScanTuning.workerCount(8, 8 * gib, 2 * gib))
        assertEquals(12, ScanTuning.workerCount(12, 12 * gib, 2 * gib))
    }

    @Test
    fun adaptsWorkerCountToAvailableMemoryAndDeviceConditions() {
        assertEquals(2, ScanTuning.workerCount(8, 8 * gib, 100 * mib))
        assertEquals(1, ScanTuning.workerCount(8, 8 * gib, 100 * mib, lowMemory = true))
        assertEquals(1, ScanTuning.workerCount(8, 8 * gib, 1024 * mib, thermalStatus = 3))
        assertEquals(7, ScanTuning.workerCount(8, 8 * gib, 1024 * mib, thermalStatus = 2))
        assertEquals(4, ScanTuning.workerCount(8, 8 * gib, 1024 * mib, powerSaveMode = true))
    }

    @Test
    fun singleCoreAndCriticalMemoryRemainSafe() {
        assertEquals(1, ScanTuning.workerCount(1, 2 * gib, gib))
        assertEquals(1, ScanTuning.workerCount(8, 8 * gib, 100 * mib))
    }

    @Test
    fun buffersScaleWithMemoryAndWorkerCount() {
        assertEquals(32 * mib.toInt(), ScanTuning.hashBufferSizeBytes(512 * mib, 4))
        assertEquals(16 * mib.toInt(), ScanTuning.hashBufferSizeBytes(64 * mib, 4))
        assertTrue(ScanTuning.hashBufferSizeBytes(512 * mib, 8) <= 32 * mib)
    }
}
