package com.example.cepkalkan

import android.Manifest
import android.app.Notification
import android.app.NotificationChannel
import android.app.NotificationManager
import android.app.PendingIntent
import android.content.Context
import android.content.Intent
import android.content.pm.PackageManager
import android.os.Build
import androidx.work.Worker
import androidx.work.WorkerParameters
import java.io.File
import java.io.FileInputStream
import java.security.MessageDigest

/**
 * Post-install check. Permission metadata is not a malware verdict; only an exact
 * SHA-256 match against the user-managed or validated Android APK threat set alerts.
 */
class PackageInstallAuditWorker(context: Context, parameters: WorkerParameters) :
    Worker(context, parameters) {

    override fun doWork(): Result {
        val packageName = inputData.getString(KEY_PACKAGE_NAME)?.takeIf { it.isNotBlank() }
            ?: return Result.failure()
        return try {
            val app = applicationContext.packageManager.getApplicationInfo(packageName, 0)
            val paths = buildList {
                app.sourceDir?.takeIf { it.isNotBlank() }?.let(::add)
                app.splitSourceDirs?.filter { it.isNotBlank() }?.let(::addAll)
            }.distinct()
            val known = ThreatHashStore.loadForThreatDetection(applicationContext.filesDir)
            val label = runCatching {
                app.loadLabel(applicationContext.packageManager).toString()
            }.getOrNull()?.take(80)?.ifBlank { packageName } ?: packageName

            paths.forEach { path ->
                val file = File(path)
                val hash = sha256(file) ?: return@forEach
                if (KnownThreatHashPolicy.matches(hash, known)) {
                    notifyConfirmedThreat(packageName, label, file.name, hash)
                }
            }
            Result.success()
        } catch (_: PackageManager.NameNotFoundException) {
            Result.success()
        } catch (_: SecurityException) {
            Result.success()
        } catch (_: Exception) {
            if (runAttemptCount < 4) Result.retry() else Result.failure()
        }
    }

    private fun sha256(file: File): String? = runCatching {
        if (!file.isFile || !file.canRead()) return null
        val digest = MessageDigest.getInstance("SHA-256")
        val buffer = ByteArray(64 * 1024)
        FileInputStream(file).use { input ->
            while (true) {
                if (isStopped) return null
                val count = input.read(buffer)
                if (count < 0) break
                if (count > 0) digest.update(buffer, 0, count)
            }
        }
        digest.digest().joinToString("") { "%02x".format(it) }
    }.getOrNull()

    @Suppress("DEPRECATION")
    private fun notifyConfirmedThreat(packageName: String, label: String, fileName: String, hash: String) {
        val canNotify = Build.VERSION.SDK_INT < 33 ||
            applicationContext.checkSelfPermission(Manifest.permission.POST_NOTIFICATIONS) == PackageManager.PERMISSION_GRANTED
        if (canNotify) {
            val manager = applicationContext.getSystemService(Context.NOTIFICATION_SERVICE) as NotificationManager
            if (Build.VERSION.SDK_INT >= 26) {
                manager.createNotificationChannel(
                    NotificationChannel(CHANNEL_ID, "Doğrulanmış tehdit uyarıları", NotificationManager.IMPORTANCE_HIGH)
                )
            }
            val openApp = PendingIntent.getActivity(
                applicationContext, packageName.hashCode(),
                Intent(applicationContext, MainActivity::class.java),
                PendingIntent.FLAG_UPDATE_CURRENT or if (Build.VERSION.SDK_INT >= 23) PendingIntent.FLAG_IMMUTABLE else 0
            )
            val builder = if (Build.VERSION.SDK_INT >= 26) Notification.Builder(applicationContext, CHANNEL_ID)
            else Notification.Builder(applicationContext)
            manager.notify(
                packageName.hashCode(),
                builder.setSmallIcon(android.R.drawable.ic_dialog_alert)
                    .setContentTitle("Çeri: doğrulanmış zararlı uygulama")
                    .setContentText("$label · $fileName")
                    .setStyle(Notification.BigTextStyle().bigText(
                        "Paket: $packageName\nSHA-256: $hash\nBu hash doğrulanmış Android APK tehdit listesiyle eşleşti. Çeri'yi açıp tam tarama ve kaldırma onayını tamamla."
                    ))
                    .setContentIntent(openApp)
                    .setAutoCancel(true)
                    .build()
            )
        }
        ThreatAlertOverlay.showConfirmedThreat(
            applicationContext,
            "Çeri: doğrulanmış zararlı uygulama",
            "$label · $fileName\nSHA-256: $hash"
        )
    }

    companion object {
        const val KEY_PACKAGE_NAME = "package_name"
        private const val CHANNEL_ID = "ceri_install_confirmed_threats"
    }
}
