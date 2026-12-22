package com.example.cepkalkan

import android.app.ActivityManager
import android.content.Context

/**
 * Adapts scanner parallelism and reusable I/O buffers to the device's live
 * resources. It can use every available CPU core; Android's emergency memory
 * and thermal signals remain authoritative to prevent process/device failure.
 */
internal object ScanTuning {
    const val MEMORY_BUDGET_PERCENT = 65
    private const val MIN_BUFFER_BYTES = 4 * 1024 * 1024
    private const val MAX_BUFFER_BYTES = 32 * 1024 * 1024
    private const val MIN_AVAILABLE_PER_WORKER = 48L * 1024L * 1024L
    private const val CRITICAL_AVAILABLE_RAM = 128L * 1024L * 1024L
    private const val LOW_RESOURCE_RAM_LIMIT = 3L * 1024L * 1024L * 1024L
    private const val LOW_RESOURCE_HASH_BUFFER_BYTES = 4 * 1024 * 1024

    fun isLowResourceDevice(totalRamBytes: Long, lowRamDevice: Boolean = false): Boolean =
        lowRamDevice || (totalRamBytes in 1..LOW_RESOURCE_RAM_LIMIT)

    fun isLowResourceDevice(context: Context): Boolean {
        val manager = context.getSystemService(Context.ACTIVITY_SERVICE) as? ActivityManager
            ?: return false
        val memory = ActivityManager.MemoryInfo()
        if (!runCatching { manager.getMemoryInfo(memory) }.isSuccess) {
            return manager.isLowRamDevice
        }
        return isLowResourceDevice(memory.totalMem, manager.isLowRamDevice)
    }

    fun workerCount(
        availableCores: Int,
        totalRamBytes: Long,
        availableRamBytes: Long = totalRamBytes,
        lowMemory: Boolean = false,
        thermalStatus: Int = 0,
        powerSaveMode: Boolean = false,
        lowRamDevice: Boolean = false
    ): Int {
        val cores = availableCores.coerceAtLeast(1)
        val totalRam = totalRamBytes.coerceAtLeast(0L)
        val availableRam = availableRamBytes.coerceAtLeast(0L)
        if (lowMemory || availableRam < CRITICAL_AVAILABLE_RAM || totalRam <= 0L) return 1
        // Older 2–3 GiB devices must not fan out into multiple native scanners.
        if (isLowResourceDevice(totalRam, lowRamDevice)) return 1

        val memoryLimitedWorkers = (availableRam / MIN_AVAILABLE_PER_WORKER)
            .coerceAtLeast(1L).coerceAtMost(Int.MAX_VALUE.toLong()).toInt()
        var workers = minOf(cores, memoryLimitedWorkers)
        if (powerSaveMode) workers = minOf(workers, maxOf(1, cores / 2))
        if (thermalStatus >= 3) workers = 1
        else if (thermalStatus == 2) workers = maxOf(1, workers - 1)
        return workers.coerceIn(1, cores)
    }

    fun hashBufferSizeBytes(
        memoryBudgetBytes: Long,
        workers: Int,
        lowResourceDevice: Boolean = false
    ): Int {
        if (lowResourceDevice) return LOW_RESOURCE_HASH_BUFFER_BYTES
        val safeWorkers = workers.coerceAtLeast(1)
        val perWorkerBudget = memoryBudgetBytes.coerceAtLeast(MIN_BUFFER_BYTES.toLong()) / safeWorkers
        return perWorkerBudget.coerceIn(MIN_BUFFER_BYTES.toLong(), MAX_BUFFER_BYTES.toLong()).toInt()
    }
}
