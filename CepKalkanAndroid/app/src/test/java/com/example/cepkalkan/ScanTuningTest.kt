package com.example.cepkalkan

import org.junit.Assert.assertEquals
import org.junit.Assert.assertTrue
import org.junit.Test

class ScanTuningTest {
    private val twoGiB = 2L * 1024L * 1024L * 1024L

    @Test
    fun fourCoreTwoGiBDeviceUsesThreeHashWorkers() {
        assertEquals(3, ScanTuning.workerCount(4, twoGiB))
    }

    @Test
    fun lowerCapacityDevicesUseFewerWorkers() {
        assertEquals(2, ScanTuning.workerCount(2, twoGiB))
        assertEquals(1, ScanTuning.workerCount(4, 1024L * 1024L * 1024L))
        assertEquals(1, ScanTuning.workerCount(1, twoGiB))
    }

    @Test
    fun threeWorkerBuffersStayWithinHalfRamBudget() {
        val budget = twoGiB * ScanTuning.MEMORY_BUDGET_PERCENT / 100L
        val bufferBytes = ScanTuning.hashBufferSizeBytes(budget, 3)
        assertEquals(16 * 1024 * 1024, bufferBytes)
        assertTrue(bufferBytes.toLong() * 3L <= budget)
    }

    @Test
    fun bufferSizeRemainsBoundedOnSmallMemoryDevices() {
        assertEquals(2 * 1024 * 1024, ScanTuning.hashBufferSizeBytes(1L, 3))
    }
}
