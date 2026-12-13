package com.example.cepkalkan

import org.junit.Assert.assertEquals
import org.junit.Assert.assertTrue
import org.junit.Test

class ScanTuningTest {
    private val twoGiB = 2L * 1024L * 1024L * 1024L
    private val oneGiB = 1024L * 1024L * 1024L
    private val mib = 1024L * 1024L

    @Test
    fun fourCoreTwoGiBDeviceUsesThreeHashWorkersWhenResourcesAreAvailable() {
        assertEquals(3, ScanTuning.workerCount(4, twoGiB, oneGiB))
    }

    @Test
    fun lowerCapacityDevicesUseFewerWorkers() {
        assertEquals(2, ScanTuning.workerCount(2, twoGiB, 700L * mib))
        assertEquals(1, ScanTuning.workerCount(4, 900L * mib, 700L * mib))
        assertEquals(1, ScanTuning.workerCount(1, twoGiB, oneGiB))
    }

    @Test
    fun availableMemoryAndPowerConditionsThrottleConcurrency() {
        assertEquals(1, ScanTuning.workerCount(4, twoGiB, 160L * mib))
        assertEquals(2, ScanTuning.workerCount(4, twoGiB, 300L * mib))
        assertEquals(1, ScanTuning.workerCount(4, twoGiB, oneGiB, lowMemory = true))
        assertEquals(1, ScanTuning.workerCount(4, twoGiB, oneGiB, thermalStatus = 3))
        assertEquals(1, ScanTuning.workerCount(4, twoGiB, oneGiB, powerSaveMode = true))
        assertEquals(2, ScanTuning.workerCount(4, twoGiB, oneGiB, thermalStatus = 2))
    }

    @Test
    fun highCapacityDevicesCanUseFourWorkersWithoutOversubscribingCores() {
        val eightGiB = 8L * oneGiB
        assertEquals(4, ScanTuning.workerCount(8, eightGiB, 2L * oneGiB))
        assertEquals(2, ScanTuning.workerCount(2, eightGiB, 2L * oneGiB))
    }

    @Test
    fun buffersStayWithinPerWorkerBudgetAndHaveMinimumSize() {
        val budget = twoGiB * ScanTuning.MEMORY_BUDGET_PERCENT / 100L
        val bufferBytes = ScanTuning.hashBufferSizeBytes(budget, 3)
        assertEquals(16 * 1024 * 1024, bufferBytes)
        assertTrue(bufferBytes.toLong() * 3L <= budget)
        assertEquals(4 * 1024 * 1024, ScanTuning.hashBufferSizeBytes(12L * mib, 3))
        assertEquals(2 * 1024 * 1024, ScanTuning.hashBufferSizeBytes(1L, 3))
    }
}
