package com.example.cepkalkan

/**
 * Conservative throughput tuning for file hashing.
 *
 * The RAM percentage is a ceiling for scan-owned working memory, not a
 * request to allocate half of physical RAM. Disk hashing does not benefit
 * from reserving unused heap, and Android must retain memory for the system.
 */
internal object ScanTuning {
    const val MEMORY_BUDGET_PERCENT = 50
    private const val MIN_RAM_FOR_THREE_WORKERS = 1536L * 1024L * 1024L
    private const val MIN_RAM_FOR_TWO_WORKERS = 1024L * 1024L * 1024L
    private const val MIN_BUFFER_BYTES = 2 * 1024 * 1024
    private const val MAX_BUFFER_BYTES = 16 * 1024 * 1024

    fun workerCount(availableCores: Int, totalRamBytes: Long): Int = when {
        availableCores >= 3 && totalRamBytes >= MIN_RAM_FOR_THREE_WORKERS -> 3
        availableCores >= 2 && totalRamBytes >= MIN_RAM_FOR_TWO_WORKERS -> 2
        else -> 1
    }

    fun hashBufferSizeBytes(memoryBudgetBytes: Long, workers: Int): Int {
        val safeWorkers = workers.coerceAtLeast(1)
        val perWorkerBudget = memoryBudgetBytes.coerceAtLeast(MIN_BUFFER_BYTES.toLong()) / safeWorkers
        return perWorkerBudget.coerceIn(MIN_BUFFER_BYTES.toLong(), MAX_BUFFER_BYTES.toLong()).toInt()
    }
}
