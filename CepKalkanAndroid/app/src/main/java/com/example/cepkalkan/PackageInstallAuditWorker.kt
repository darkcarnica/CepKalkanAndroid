package com.example.cepkalkan

import android.Manifest
import android.app.Notification
import android.app.NotificationChannel
import android.app.NotificationManager
import android.app.PendingIntent
import android.content.Context
import android.content.Intent
import android.content.pm.ApplicationInfo
import android.content.pm.PackageInfo
import android.content.pm.PackageManager
import android.os.Build
import androidx.work.Worker
import androidx.work.WorkerParameters

/** Local post-install configuration triage, not a malware verdict. */
class PackageInstallAuditWorker(context: Context, parameters: WorkerParameters) :
    Worker(context, parameters) {

    override fun doWork(): Result {
        val packageName = inputData.getString(KEY_PACKAGE_NAME)?.takeIf { it.isNotBlank() }
            ?: return Result.failure()
        return try {
            val info = loadPackageInfo(applicationContext.packageManager, packageName)
                ?: return Result.success()
            val appInfo = info.applicationInfo ?: return Result.success()
            if (AppPackageOriginPolicy.isPreinstalledSystemApp(appInfo.flags)) {
                return Result.success()
            }
            val installer = AppPackageOriginPolicy.installSource(
                applicationContext.packageManager, packageName
            )
            if (AppPackageOriginPolicy.isTrustedStoreInstaller(installer)) {
                return Result.success()
            }
            val requested = info.requestedPermissions?.toSet().orEmpty()
            val hasAccessibility = info.services.orEmpty().any {
                it.permission == "android.permission.BIND_ACCESSIBILITY_SERVICE"
            }
            val exposed = countExportedUnprotected(info)
            val assessment = AppRiskPolicy.assess(
                AppRiskSignals(
                    requestedPermissions = requested,
                    hasAccessibilityService = hasAccessibility,
                    debuggable = appInfo.flags and ApplicationInfo.FLAG_DEBUGGABLE != 0,
                    testOnly = appInfo.flags and ApplicationInfo.FLAG_TEST_ONLY != 0,
                    targetSdkVersion = appInfo.targetSdkVersion,
                    exportedUnprotectedComponents = exposed
                )
            )
            if (assessment.level != AppRiskLevel.CLEAR) {
                val label = runCatching {
                    appInfo.loadLabel(applicationContext.packageManager).toString()
                }.getOrNull()?.take(80)?.ifBlank { packageName } ?: packageName
                notifyReview(packageName, label, assessment)
            }
            Result.success()
        } catch (_: PackageManager.NameNotFoundException) {
            Result.success()
        } catch (_: SecurityException) {
            Result.success()
        } catch (_: Exception) {
            Result.retry()
        }
    }

    @Suppress("DEPRECATION")
    private fun loadPackageInfo(pm: PackageManager, packageName: String): PackageInfo? {
        val flags = PackageManager.GET_PERMISSIONS or PackageManager.GET_SERVICES or
            PackageManager.GET_ACTIVITIES or PackageManager.GET_RECEIVERS or PackageManager.GET_PROVIDERS
        return pm.getPackageInfo(packageName, flags)
    }

    private fun countExportedUnprotected(info: PackageInfo): Int {
        var count = 0
        info.activities.orEmpty().forEach { if (it.exported && it.permission.isNullOrBlank()) count++ }
        info.services.orEmpty().forEach { if (it.exported && it.permission.isNullOrBlank()) count++ }
        info.receivers.orEmpty().forEach { if (it.exported && it.permission.isNullOrBlank()) count++ }
        info.providers.orEmpty().forEach {
            if (it.exported && it.readPermission.isNullOrBlank() && it.writePermission.isNullOrBlank()) count++
        }
        return count
    }

    private fun notifyReview(packageName: String, label: String, assessment: AppRiskAssessment) {
        if (Build.VERSION.SDK_INT >= 33 &&
            applicationContext.checkSelfPermission(Manifest.permission.POST_NOTIFICATIONS) != PackageManager.PERMISSION_GRANTED
        ) return
        val manager = applicationContext.getSystemService(Context.NOTIFICATION_SERVICE) as NotificationManager
        if (Build.VERSION.SDK_INT >= 26) {
            manager.createNotificationChannel(
                NotificationChannel(CHANNEL_ID, "Yeni uygulama güvenlik uyarıları", NotificationManager.IMPORTANCE_DEFAULT)
            )
        }
        val level = if (assessment.level == AppRiskLevel.HIGH) "Yüksek risk sinyalleri" else "Gözden geçir"
        val details = assessment.reasons.take(3).joinToString(" · ")
        val openApp = PendingIntent.getActivity(
            applicationContext, packageName.hashCode(),
            Intent(applicationContext, MainActivity::class.java),
            PendingIntent.FLAG_UPDATE_CURRENT or PendingIntent.FLAG_IMMUTABLE
        )
        val builder = if (Build.VERSION.SDK_INT >= 26) Notification.Builder(applicationContext, CHANNEL_ID)
        else Notification.Builder(applicationContext)
        val notification = builder
            .setSmallIcon(android.R.drawable.ic_dialog_alert)
            .setContentTitle("Çeri: $level")
            .setContentText("$label · $details")
            .setStyle(Notification.BigTextStyle().bigText(
                "$label ($packageName) için yapılandırma sinyalleri bulundu.\n" +
                    assessment.reasons.joinToString("\n") +
                    "\nBu uyarı virüs tespiti değildir; uygulamayı kendin incele."
            ))
            .setContentIntent(openApp)
            .setAutoCancel(true)
            .build()
        manager.notify(packageName.hashCode(), notification)
    }

    companion object {
        const val KEY_PACKAGE_NAME = "package_name"
        private const val CHANNEL_ID = "ceri_install_audit"
    }
}
