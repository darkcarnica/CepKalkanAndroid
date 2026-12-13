package com.example.cepkalkan

import android.content.BroadcastReceiver
import android.content.Context
import android.content.Intent
import androidx.work.Data
import androidx.work.ExistingWorkPolicy
import androidx.work.OneTimeWorkRequestBuilder
import androidx.work.WorkManager

/** Queues a local security triage whenever an app is installed or replaced. */
class PackageInstallMonitorReceiver : BroadcastReceiver() {
    override fun onReceive(context: Context, intent: Intent) {
        val action = intent.action ?: return
        if (action != Intent.ACTION_PACKAGE_ADDED && action != Intent.ACTION_PACKAGE_REPLACED) return
        if (action == Intent.ACTION_PACKAGE_ADDED && intent.getBooleanExtra(Intent.EXTRA_REPLACING, false)) return
        val packageName = intent.data?.schemeSpecificPart?.takeIf { it.isNotBlank() } ?: return
        if (packageName == context.packageName) return

        val request = OneTimeWorkRequestBuilder<PackageInstallAuditWorker>()
            .setInputData(Data.Builder().putString(PackageInstallAuditWorker.KEY_PACKAGE_NAME, packageName).build())
            .build()
        WorkManager.getInstance(context).enqueueUniqueWork(
            "ceri_install_audit_$packageName", ExistingWorkPolicy.REPLACE, request
        )
    }
}
