package com.example.cepkalkan

import android.Manifest
import android.app.Notification
import android.app.NotificationChannel
import android.app.NotificationManager
import android.content.Context
import android.content.pm.PackageManager
import android.net.Uri
import android.os.Build
import androidx.work.Worker
import androidx.work.WorkerParameters

/** Periodic scan of only the SAF folder explicitly selected by the user. */
class FolderScanWorker(context: Context, parameters: WorkerParameters) : Worker(context, parameters) {
    override fun doWork(): Result {
        val treeUri = inputData.getString(KEY_TREE_URI)?.let(Uri::parse) ?: return Result.failure()
        return try {
            val result = SafFolderScanner.scan(
                applicationContext.contentResolver,
                treeUri,
                ThreatHashStore.load(applicationContext.filesDir),
                maxFiles = 2_500,
                maxBytesPerFile = 16L * 1024L * 1024L,
                maxTotalBytes = 128L * 1024L * 1024L,
                maxEntries = 12_500
            )
            if (result.hashMatches > 0) notifyFinding(result.hashMatches, result.filesSeen)
            Result.success()
        } catch (_: SecurityException) {
            Result.failure()
        } catch (_: Exception) {
            Result.retry()
        }
    }

    @Suppress("DEPRECATION")
    private fun notifyFinding(matches: Int, filesSeen: Int) {
        if (Build.VERSION.SDK_INT >= 33 &&
            applicationContext.checkSelfPermission(Manifest.permission.POST_NOTIFICATIONS) != PackageManager.PERMISSION_GRANTED
        ) return

        val manager = applicationContext.getSystemService(Context.NOTIFICATION_SERVICE) as NotificationManager
        if (Build.VERSION.SDK_INT >= 26) {
            manager.createNotificationChannel(
                NotificationChannel(CHANNEL_ID, "CepKalkan tarama uyarıları", NotificationManager.IMPORTANCE_DEFAULT)
            )
        }
        val builder = if (Build.VERSION.SDK_INT >= 26) {
            Notification.Builder(applicationContext, CHANNEL_ID)
        } else {
            Notification.Builder(applicationContext)
        }
        val notification = builder
            .setSmallIcon(android.R.drawable.ic_dialog_alert)
            .setContentTitle("CepKalkan: tehdit listesi eşleşmesi")
            .setContentText("$matches eşleşme bulundu; $filesSeen dosya incelendi.")
            .setAutoCancel(true)
            .build()
        manager.notify(NOTIFICATION_ID, notification)
    }

    companion object {
        const val KEY_TREE_URI = "selected_tree_uri"
        private const val CHANNEL_ID = "cepkalkan_scan_alerts"
        private const val NOTIFICATION_ID = 4102
    }
}
