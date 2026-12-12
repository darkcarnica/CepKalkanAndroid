package com.example.cepkalkan

import android.content.Context
import androidx.work.Worker
import androidx.work.WorkerParameters

/** Daily background refresh. Only threat indicators are downloaded; user files are never uploaded. */
class ThreatDatabaseUpdateWorker(
    context: Context,
    parameters: WorkerParameters
) : Worker(context, parameters) {
    override fun doWork(): Result {
        return try {
            ThreatFeedUpdater.update(applicationContext)
            Result.success()
        } catch (_: Exception) {
            if (runAttemptCount < 4) Result.retry() else Result.failure()
        }
    }
}
