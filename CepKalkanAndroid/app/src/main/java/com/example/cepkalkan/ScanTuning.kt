package com.example.cepkalkan

/**
 * Chooses a bounded scan profile from the phone's actual resources.
 *
 * The scan never tries to consume the memory budget. The budget only caps
 * reusable read buffers; Android and foreground apps keep priority.
 */
internal object ScanTuning {
    const val MEMORY_BUDGET_PERCENT = 50
    private const val MIN_RAM_FOR_TWO_WORKERS = 1024L * 1024L * 1024L
    private const val MIN_RAM_FOR_THREE_WORKERS = 1536L * 1024L * 1024L
    private const val MIN_RAM_FOR_FOUR_WORKERS = 4L * 1024L * 1024L * 1024L
    private const val MIN_AVAILABLE_FOR_TWO = 256L * 1024L * 1024L
    private const val MIN_AVAILABLE_FOR_THREE = 384L * 1024L * 1024L
    private const val MIN_AVAILABLE_FOR_FOUR = 640L * 1024L * 1024L
    private const val CRITICAL_AVAILABLE_RAM = 192L * 1024L * 1024L
    private const val MIN_BUFFER_BYTES = 2 * 1024 * 1024
    private const val MAX_BUFFER_BYTES = 16 * 1024 * 1024

    /**
     * thermalStatus follows Android PowerManager thermal levels:
     * 0/1 = none/light, 2 = moderate, 3+ = severe or worse.
     */
    fun workerCount(
        availableCores: Int,
        totalRamBytes: Long,
        availableRamBytes: Long = totalRamBytes,
        lowMemory: Boolean = false,
        thermalStatus: Int = 0,
        powerSaveMode: Boolean = false
    ): Int {
        val cores = availableCores.coerceAtLeast(1)
        val totalRam = totalRamBytes.coerceAtLeast(0L)
        val availableRam = availableRamBytes.coerceAtLeast(0L)

        var workers = when {
            cores >= 8 && totalRam >= MIN_RAM_FOR_FOUR_WORKERS &&
                availableRam >= MIN_AVAILABLE_FOR_FOUR -> 4
            cores >= 6 && totalRam >= MIN_RAM_FOR_FOUR_WORKERS &&
                availableRam >= MIN_AVAILABLE_FOR_FOUR -> 4
            cores >= 4 && totalRam >= MIN_RAM_FOR_THREE_WORKERS &&
                availableRam >= MIN_AVAILABLE_FOR_THREE -> 3
            cores >= 2 && totalRam >= MIN_RAM_FOR_TWO_WORKERS &&
                availableRam >= MIN_AVAILABLE_FOR_TWO -> 2
            else -> 1
        }

        if (lowMemory || availableRam < CRITICAL_AVAILABLE_RAM || powerSaveMode) {
            workers = 1
        } else if (availableRam < MIN_AVAILABLE_FOR_THREE) {
            workers = workers.coerceAtMost(2)
        }

        workers = when {
            thermalStatus >= 3 -> 1
            thermalStatus == 2 -> (workers - 1).coerceAtLeast(1)
            else -> workers
        }

        return workers.coerceIn(1, minOf(cores, 4))
    }

    fun hashBufferSizeBytes(memoryBudgetBytes: Long, workers: Int): Int {
        val safeWorkers = workers.coerceAtLeast(1)
        val perWorkerBudget = memoryBudgetBytes.coerceAtLeast(MIN_BUFFER_BYTES.toLong()) / safeWorkers
        return perWorkerBudget.coerceIn(MIN_BUFFER_BYTES.toLong(), MAX_BUFFER_BYTES.toLong()).toInt()
    }
}
