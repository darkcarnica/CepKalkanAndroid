package com.example.cepkalkan

import android.Manifest
import android.app.Notification
import android.app.NotificationChannel
import android.app.NotificationManager
import android.content.Context
import android.content.pm.PackageManager
import android.os.Build
import android.os.Environment
import androidx.work.Worker
import androidx.work.WorkerParameters

/** Scheduled device-wide shared-storage scan. Android still controls when periodic work runs. */
class FolderScanWorker(context: Context, parameters: WorkerParameters) : Worker(context, parameters) {
    override fun doWork(): Result {
        val hasAccess = if (Build.VERSION.SDK_INT >= 30) {
            Environment.isExternalStorageManager()
        } else {
            applicationContext.checkSelfPermission(android.Manifest.permission.READ_EXTERNAL_STORAGE) == PackageManager.PERMISSION_GRANTED
        }
        if (!hasAccess) return Result.failure()
        return try {
            val result = DeviceStorageScanner.scan(applicationContext)
            if (result.matches > 0) notifyFinding(result.matches, result.filesHashed)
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
                NotificationChannel(CHANNEL_ID, "KalkanX güvenlik uyarıları", NotificationManager.IMPORTANCE_DEFAULT)
            )
        }
        val builder = if (Build.VERSION.SDK_INT >= 26) Notification.Builder(applicationContext, CHANNEL_ID)
        else Notification.Builder(applicationContext)
        manager.notify(NOTIFICATION_ID, builder
            .setSmallIcon(android.R.drawable.ic_dialog_alert)
            .setContentTitle("KalkanX: tehdit listesi eşleşmesi")
            .setContentText("$matches eşleşme bulundu; $filesSeen dosya incelendi.")
            .setAutoCancel(true)
            .build())
    }

    companion object {
        private const val CHANNEL_ID = "kalkanx_scan_alerts"
        private const val NOTIFICATION_ID = 5102
    }
}
