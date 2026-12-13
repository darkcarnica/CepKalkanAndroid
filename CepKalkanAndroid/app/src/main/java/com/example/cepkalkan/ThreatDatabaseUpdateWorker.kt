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
            val hashResult = runCatching { ThreatFeedUpdater.update(applicationContext) }
            val domainResult = runCatching { DomainThreatFeedUpdater.update(applicationContext) }
            if (hashResult.isSuccess && domainResult.isSuccess) Result.success()
            else if (runAttemptCount < 4) Result.retry() else Result.failure()
        } catch (_: Exception) {
            if (runAttemptCount < 4) Result.retry() else Result.failure()
        }
    }
}
