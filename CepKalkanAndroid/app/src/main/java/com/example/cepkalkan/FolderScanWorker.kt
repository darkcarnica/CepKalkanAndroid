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
            val result = DeviceStorageScanner.scan(applicationContext, { isStopped }, DeviceScanMode.QUICK)
            val yaraMatches = result.findings.count { it.startsWith("YARA KURAL EŞLEŞMESİ:") }
            if (ScanNotificationPolicy.shouldNotify(result.matches, result.apkSuspicious, yaraMatches)) {
                notifyFinding(result.matches, result.apkSuspicious + yaraMatches, result.filesHashed)
            }
            Result.success()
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
            .setContentText("Hızlı tarama: uygulamalar ve riskli dosyalar kontrol ediliyor.")
            .setOngoing(true)
            .build()
        val type = if (Build.VERSION.SDK_INT >= 29) ServiceInfo.FOREGROUND_SERVICE_TYPE_DATA_SYNC else 0
        return ForegroundInfo(NOTIFICATION_ID + 1, notification, type)
    }

    @Suppress("DEPRECATION")
    private fun notifyFinding(knownMatches: Int, reviewSignals: Int, filesSeen: Int) {
        if (Build.VERSION.SDK_INT >= 33 &&
            applicationContext.checkSelfPermission(Manifest.permission.POST_NOTIFICATIONS) != PackageManager.PERMISSION_GRANTED
        ) return
        val manager = applicationContext.getSystemService(Context.NOTIFICATION_SERVICE) as NotificationManager
        if (Build.VERSION.SDK_INT >= 26) {
            manager.createNotificationChannel(
                NotificationChannel(CHANNEL_ID, "Çeri güvenlik uyarıları", NotificationManager.IMPORTANCE_DEFAULT)
            )
        }
        val confirmed = knownMatches > 0
        val builder = if (Build.VERSION.SDK_INT >= 26) Notification.Builder(applicationContext, CHANNEL_ID)
        else Notification.Builder(applicationContext)
        val message = buildString {
            if (confirmed) append("$knownMatches bilinen hash eşleşmesi")
            if (reviewSignals > 0) {
                if (isNotEmpty()) append(" · ")
                append("$reviewSignals YARA/APK inceleme bulgusu")
            }
            if (isNotEmpty()) append(" · ")
            append("$filesSeen dosya kontrol edildi")
        }
        manager.notify(NOTIFICATION_ID, builder
            .setSmallIcon(android.R.drawable.ic_dialog_alert)
            .setContentTitle(if (confirmed) "Çeri: bilinen tehdit eşleşmesi" else "Çeri: inceleme önerisi")
            .setContentText(message)
            .setAutoCancel(true)
            .build())
    }

    companion object {
        private const val CHANNEL_ID = "ceri_scan_alerts"
        private const val NOTIFICATION_ID = 5102
    }
}
