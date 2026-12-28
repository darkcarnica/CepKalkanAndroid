package com.example.cepkalkan

import android.Manifest
import android.app.Notification
import android.app.NotificationChannel
import android.app.NotificationManager
import android.content.Context
import android.content.pm.PackageManager
import android.content.pm.ServiceInfo
import android.os.Build
import android.os.Environment
import android.os.PowerManager
import androidx.work.Worker
import androidx.work.WorkerParameters
import androidx.work.ForegroundInfo
import java.util.concurrent.TimeUnit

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
            // This timeout only waits for foreground-notification setup; it is not a scan-duration limit.
            setForegroundAsync(createForegroundInfo()).get(10, TimeUnit.SECONDS)
            val powerManager = applicationContext.getSystemService(Context.POWER_SERVICE) as? PowerManager
            val wakeLock = powerManager?.newWakeLock(PowerManager.PARTIAL_WAKE_LOCK, "Ceri:PeriodicDeepScan")
            try {
                wakeLock?.setReferenceCounted(false)
                wakeLock?.acquire(MAX_SCAN_WAKE_LOCK_MILLIS)
                val result = DeviceStorageScanner.scan(applicationContext, { isStopped }, DeviceScanMode.QUICK)
                if (ScanNotificationPolicy.shouldNotify(result.matches)) {
                    notifyFinding(result.matches)
                }
                Result.success()
            } finally {
                runCatching {
                    if (wakeLock?.isHeld == true) wakeLock.release()
                }
            }
        } catch (_: SecurityException) {
            Result.failure()
        } catch (_: Exception) {
            Result.retry()
        }
    }

    private fun createForegroundInfo(): ForegroundInfo {
        val manager = applicationContext.getSystemService(Context.NOTIFICATION_SERVICE) as NotificationManager
        if (Build.VERSION.SDK_INT >= 26) {
            manager.createNotificationChannel(
                NotificationChannel(CHANNEL_ID, "Çeri güvenlik taramaları", NotificationManager.IMPORTANCE_LOW)
            )
        }
        val builder = if (Build.VERSION.SDK_INT >= 26) Notification.Builder(applicationContext, CHANNEL_ID)
        else Notification.Builder(applicationContext)
        val notification = builder
            .setSmallIcon(android.R.drawable.ic_menu_search)
            .setContentTitle("Çeri güvenlik taraması")
            .setContentText("Planlı hızlı kontrol: yüksek öncelikli dosya türleri ve kurulu uygulama kaynakları kontrol ediliyor.")
            .setOngoing(true)
            .build()
        val type = if (Build.VERSION.SDK_INT >= 29) ServiceInfo.FOREGROUND_SERVICE_TYPE_DATA_SYNC else 0
        return ForegroundInfo(NOTIFICATION_ID + 1, notification, type)
    }

    @Suppress("DEPRECATION")
    private fun notifyFinding(knownMatches: Int) {
        if (Build.VERSION.SDK_INT >= 33 &&
            applicationContext.checkSelfPermission(Manifest.permission.POST_NOTIFICATIONS) != PackageManager.PERMISSION_GRANTED
        ) return
        val manager = applicationContext.getSystemService(Context.NOTIFICATION_SERVICE) as NotificationManager
        if (Build.VERSION.SDK_INT >= 26) {
            manager.createNotificationChannel(
                NotificationChannel(CHANNEL_ID, "Çeri güvenlik uyarıları", NotificationManager.IMPORTANCE_DEFAULT)
            )
        }
        val builder = if (Build.VERSION.SDK_INT >= 26) Notification.Builder(applicationContext, CHANNEL_ID)
        else Notification.Builder(applicationContext)
        manager.notify(NOTIFICATION_ID, builder
            .setSmallIcon(android.R.drawable.ic_dialog_alert)
            .setContentTitle("Çeri: doğrulanmış tehdit eşleşmesi")
            .setContentText("$knownMatches doğrulanmış zararlı SHA-256 eşleşmesi bulundu.")
            .setAutoCancel(true)
            .build())
    }

    companion object {
        private const val MAX_SCAN_WAKE_LOCK_MILLIS = 3L * 60L * 60L * 1000L
        private const val CHANNEL_ID = "ceri_scan_alerts"
        private const val NOTIFICATION_ID = 5102
    }
}
