package com.example.cepkalkan

import android.app.Notification
import android.app.NotificationChannel
import android.app.NotificationManager
import android.app.PendingIntent
import android.app.Service
import android.content.Context
import android.content.Intent
import android.content.pm.ServiceInfo
import android.os.Build
import android.os.IBinder
import android.os.Process
import android.os.PowerManager
import android.os.SystemClock
import org.json.JSONArray
import org.json.JSONObject
import java.util.concurrent.Executors

internal data class ScanServiceUiState(
    val running: Boolean,
    val interrupted: Boolean,
    val mode: DeviceScanMode,
    val includeAppAudit: Boolean,
    val progressText: String
)

internal data class CompletedScanResult(
    val mode: DeviceScanMode,
    val includeAppAudit: Boolean,
    val cancelled: Boolean,
    val partial: Boolean,
    val failed: Boolean,
    val filesSeen: Int,
    val bytesRead: Long,
    val matches: Int,
    val report: String,
    val confirmedThreats: List<ConfirmedThreatFile>
)

/**
 * Owns user-started scans independently of MainActivity.
 *
 * The ongoing special-use foreground service keeps the scan alive when the
 * dashboard is no longer visible. Android may still stop a process under
 * exceptional resource or user/system conditions; incomplete runs are never
 * reported as clean.
 */
class ScanForegroundService : Service() {
    private val scanExecutor = Executors.newSingleThreadExecutor { task ->
        Thread({
            if (ScanTuning.isLowResourceDevice(applicationContext)) {
                runCatching { Process.setThreadPriority(Process.THREAD_PRIORITY_BACKGROUND) }
            }
            task.run()
        }, "Ceri-DeviceScan").apply { isDaemon = true }
    }

    @Volatile private var cancelRequested = false
    @Volatile private var running = false
    @Volatile private var completed = false
    private var activeMode = DeviceScanMode.QUICK
    private var includeAppAudit = false
    private var lastNotificationAt = 0L
    @Volatile private var scanWakeLock: PowerManager.WakeLock? = null

    override fun onCreate() {
        super.onCreate()
        serviceInstanceActive = true
        createChannels()
    }

    override fun onBind(intent: Intent?): IBinder? = null

    override fun onStartCommand(intent: Intent?, flags: Int, startId: Int): Int {
        when (intent?.action) {
            ACTION_STOP -> {
                if (running) {
                    cancelRequested = true
                    updateForegroundText("Tarama güvenli şekilde durduruluyor…")
                    sendPhase("Tarama güvenli şekilde durduruluyor…")
                } else {
                    stopSelf()
                }
            }
            ACTION_START -> {
                if (!running) {
                    activeMode = runCatching {
                        DeviceScanMode.valueOf(intent.getStringExtra(EXTRA_MODE) ?: DeviceScanMode.QUICK.name)
                    }.getOrDefault(DeviceScanMode.QUICK)
                    includeAppAudit = intent.getBooleanExtra(EXTRA_INCLUDE_APP_AUDIT, false)
                    beginScan()
                }
            }
        }
        return START_NOT_STICKY
    }

    private fun acquireScanWakeLock() {
        val powerManager = getSystemService(Context.POWER_SERVICE) as PowerManager
        val lock = powerManager.newWakeLock(PowerManager.PARTIAL_WAKE_LOCK, "Ceri:DeviceScan")
        lock.setReferenceCounted(false)
        lock.acquire(MAX_SCAN_WAKE_LOCK_MILLIS)
        scanWakeLock = lock
    }

    private fun releaseScanWakeLock() {
        val lock = scanWakeLock
        scanWakeLock = null
        if (lock != null) {
            runCatching {
                if (lock.isHeld) lock.release()
            }
        }
    }

    private fun beginScan() {
        running = true
        cancelRequested = false
        completed = false
        getSharedPreferences(PREFS, MODE_PRIVATE).edit()
            .putBoolean(KEY_RUNNING, true)
            .putBoolean(KEY_INTERRUPTED, false)
            .putBoolean(KEY_INCLUDE_AUDIT, includeAppAudit)
            .putString(KEY_MODE, activeMode.name)
            .putString(KEY_PROGRESS, "Tarama hazırlanıyor…")
            .apply()

        // The service was started from the visible Çeri activity; promote it
        // immediately before doing any lengthy work.
        startForegroundCompat()
        runCatching { acquireScanWakeLock() }.onFailure {
            sendPhase("Tarama başladı; Android ekran kapalı CPU kilidine izin vermedi. Kapsam raporlanmaya devam edecek.")
        }
        sendPhase(if (activeMode == DeviceScanMode.DEEP) "Derin tarama başlatıldı." else "Hızlı tarama başlatıldı.")
        scanExecutor.execute { runScan() }
    }

    private fun runScan() {
        var summary: DeviceScanSummary? = null
        var auditCompleted = !includeAppAudit
        var auditCancelled = false
        var auditReport: String? = null
        var failureMessage: String? = null

        try {
            summary = DeviceStorageScanner.scan(
                applicationContext,
                { cancelRequested || Thread.currentThread().isInterrupted },
                activeMode
            ) { progress ->
                publishProgress(progress)
            }
        } catch (error: Exception) {
            failureMessage = error.message ?: error.javaClass.simpleName
        }

        if (includeAppAudit && summary != null && !summary.cancelled && !cancelRequested) {
            sendPhase("Dosya taraması bitti. Görünür uygulamaların güvenlik ayarları inceleniyor…")
            updateForegroundText("Yüklü uygulamaların izinleri ve paket ayarları denetleniyor…")
            val auditResult = runCatching {
                InstalledAppAuditor.audit(applicationContext) {
                    cancelRequested || Thread.currentThread().isInterrupted
                }
            }
            auditResult.fold(
                onSuccess = { audit ->
                    auditCancelled = audit.cancelled
                    auditCompleted = !audit.cancelled && !cancelRequested
                    auditReport = audit.toReport()
                },
                onFailure = { error ->
                    auditCompleted = false
                    auditReport = "Yüklü uygulama denetimi tamamlanamadı: " +
                        (error.message ?: error.javaClass.simpleName)
                }
            )
        }

        val userCancelled = cancelRequested || summary?.cancelled == true || auditCancelled
        val failed = summary == null
        val partial = failed || summary?.isPartial != false || !auditCompleted || userCancelled
        val report = buildString {
            if (summary != null) append(summary.report())
            else appendLine("Tarama tamamlanamadı. Hata: " + (failureMessage ?: "Bilinmeyen hata"))
            auditReport?.let {
                appendLine()
                appendLine(it)
            }
            if (userCancelled) {
                appendLine()
                appendLine("Tarama kullanıcı isteğiyle durduruldu. Tamamlanmayan içerikler temiz kabul edilmedi.")
            }
        }
        val threats = summary?.confirmedThreats.orEmpty()

        saveCompletedResult(
            mode = activeMode,
            includeAudit = includeAppAudit,
            cancelled = userCancelled,
            partial = partial,
            failed = failed,
            filesSeen = summary?.filesSeen ?: 0,
            bytesRead = summary?.contentBytesRead ?: 0L,
            matches = summary?.matches ?: 0,
            report = report,
            threats = threats
        )

        if (threats.isNotEmpty()) {
            runCatching {
                ThreatAlertOverlay.showConfirmedThreat(
                    applicationContext,
                    "Çeri: doğrulanmış tehdit bulundu",
                    threats.size.toString() + " doğrulanmış SHA-256 tehdit eşleşmesi bulundu. Ayrıntıları ve karantina seçeneklerini incele."
                )
            }
        }

        completed = true
        running = false
        sendBroadcast(Intent(ACTION_COMPLETED).setPackage(packageName))
        runCatching { notifyCompletion(summary, userCancelled, partial, threats.size) }
        stopForeground(STOP_FOREGROUND_REMOVE)
        stopSelf()
    }

    private fun publishProgress(progress: DeviceScanProgress) {
        val now = SystemClock.elapsedRealtime()
        val mbRead = progress.bytesDone / (1024L * 1024L)
        val text = buildString {
            append(if (activeMode == DeviceScanMode.DEEP) "Derin tarama" else "Hızlı tarama")
            append(" · Envanter ").append(progress.appsDone).append('/').append(progress.appsTotal)
            append(" · APK ").append(progress.apkPathsProcessed).append('/').append(progress.apkPathsDiscovered)
            append(" · Depolama ").append(progress.filesDone).append(" dosya")
            append(" · SHA-256 ").append(progress.apkPathsSha256Verified + progress.filesSha256Verified)
            append(" · YARA ").append(progress.yaraFilesScanned).append(" tarama / ")
                .append(progress.yaraCacheHits).append(" önbellek")
            append(" · ").append(mbRead).append(" MB okundu")
        }
        if (now - lastNotificationAt >= NOTIFICATION_UPDATE_INTERVAL_MS) {
            lastNotificationAt = now
            getSharedPreferences(PREFS, MODE_PRIVATE).edit().putString(KEY_PROGRESS, text).apply()
            runCatching { updateForegroundText(text) }
        }

        sendBroadcast(
            Intent(ACTION_PROGRESS)
                .setPackage(packageName)
                .putExtra(EXTRA_MODE, activeMode.name)
                .putExtra(EXTRA_STAGE, progress.stage.name)
                .putExtra("filesDone", progress.filesDone)
                .putExtra("appsDone", progress.appsDone)
                .putExtra("appsTotal", progress.appsTotal)
                .putExtra("apkPathsDiscovered", progress.apkPathsDiscovered)
                .putExtra("apkPathsProcessed", progress.apkPathsProcessed)
                .putExtra("apkPathsSha256Verified", progress.apkPathsSha256Verified)
                .putExtra("filesSha256Verified", progress.filesSha256Verified)
                .putExtra("yaraFilesScanned", progress.yaraFilesScanned)
                .putExtra("yaraCacheHits", progress.yaraCacheHits)
                .putExtra("yaraFilesInProgress", progress.yaraFilesInProgress)
                .putExtra("yaraArchiveEntriesScanned", progress.yaraArchiveEntriesScanned)
                .putExtra("yaraBytesProcessed", progress.yaraBytesProcessed)
                .putExtra("bytesDone", progress.bytesDone)
                .putExtra("bytesPerSecond", progress.bytesPerSecond)
                .putExtra("filesPerSecond", progress.filesPerSecond)
                .putExtra("cpuPercentTotal", progress.cpuPercentTotal)
                .putExtra("cpuPercentOneCore", progress.cpuPercentOneCore)
                .putExtra("memoryPssMb", progress.memoryPssMb)
                .putExtra("memoryPercentRam", progress.memoryPercentRam)
                .putExtra("cpuCores", progress.cpuCores)
                .putExtra("elapsedMillis", progress.elapsedMillis)
                .putExtra("workerCount", progress.workerCount)
                .putExtra("hashBufferMb", progress.hashBufferMb)
                .putExtra("memoryBudgetPercent", progress.memoryBudgetPercent)
        )
    }

    private fun sendPhase(message: String) {
        getSharedPreferences(PREFS, MODE_PRIVATE).edit().putString(KEY_PROGRESS, message).apply()
        sendBroadcast(
            Intent(ACTION_PHASE)
                .setPackage(packageName)
                .putExtra(EXTRA_PROGRESS_TEXT, message)
        )
    }

    private fun startForegroundCompat() {
        val notification = buildRunningNotification("Tarama hazırlanıyor…")
        if (Build.VERSION.SDK_INT >= 34) {
            startForeground(
                NOTIFICATION_ID,
                notification,
                ServiceInfo.FOREGROUND_SERVICE_TYPE_SPECIAL_USE
            )
        } else {
            startForeground(NOTIFICATION_ID, notification)
        }
    }

    private fun updateForegroundText(message: String) {
        val manager = getSystemService(Context.NOTIFICATION_SERVICE) as NotificationManager
        manager.notify(NOTIFICATION_ID, buildRunningNotification(message))
    }

    private fun buildRunningNotification(message: String): Notification {
        val openApp = PendingIntent.getActivity(
            this,
            0,
            Intent(this, MainActivity::class.java),
            PendingIntent.FLAG_UPDATE_CURRENT or PendingIntent.FLAG_IMMUTABLE
        )
        val stopIntent = PendingIntent.getService(
            this,
            1,
            Intent(this, ScanForegroundService::class.java).setAction(ACTION_STOP),
            PendingIntent.FLAG_UPDATE_CURRENT or PendingIntent.FLAG_IMMUTABLE
        )
        val builder = if (Build.VERSION.SDK_INT >= 26) Notification.Builder(this, CHANNEL_ID)
        else Notification.Builder(this)
        return builder
            .setSmallIcon(android.R.drawable.ic_menu_search)
            .setContentTitle(if (activeMode == DeviceScanMode.DEEP) "Çeri derin tarama" else "Çeri güvenlik taraması")
            .setContentText(message)
            .setContentIntent(openApp)
            .setOngoing(true)
            .setOnlyAlertOnce(true)
            .addAction(Notification.Action.Builder(android.R.drawable.ic_menu_close_clear_cancel, "Durdur", stopIntent).build())
            .build()
    }

    private fun notifyCompletion(
        summary: DeviceScanSummary?,
        userCancelled: Boolean,
        partial: Boolean,
        threatCount: Int
    ) {
        val manager = getSystemService(Context.NOTIFICATION_SERVICE) as NotificationManager
        val title = when {
            threatCount > 0 -> "Çeri: doğrulanmış tehdit bulundu"
            userCancelled -> "Çeri taraması durduruldu"
            summary == null -> "Çeri taraması tamamlanamadı"
            partial -> "Çeri taraması kısmi tamamlandı"
            else -> "Çeri taraması tamamlandı"
        }
        val body = when {
            threatCount > 0 -> threatCount.toString() + " doğrulanmış tehdit eşleşmesi · Ayrıntıları incele"
            summary == null -> "Tarama hatası oluştu; kapsam doğrulanamadı."
            partial -> "Bazı içerikler tamamlanamadı veya erişilemedi. Temiz kabul edilmedi."
            else -> "Erişilebilir tarama kapsamı kontrol edildi; doğrulanmış tehdit eşleşmesi yok."
        }
        val openApp = PendingIntent.getActivity(
            this,
            2,
            Intent(this, MainActivity::class.java),
            PendingIntent.FLAG_UPDATE_CURRENT or PendingIntent.FLAG_IMMUTABLE
        )
        val builder = if (Build.VERSION.SDK_INT >= 26) Notification.Builder(this, RESULTS_CHANNEL_ID)
        else Notification.Builder(this)
        manager.notify(
            RESULT_NOTIFICATION_ID,
            builder.setSmallIcon(if (threatCount > 0) android.R.drawable.ic_dialog_alert else android.R.drawable.ic_menu_search)
                .setContentTitle(title)
                .setContentText(body)
                .setContentIntent(openApp)
                .setAutoCancel(true)
                .build()
        )
    }

    private fun saveCompletedResult(
        mode: DeviceScanMode,
        includeAudit: Boolean,
        cancelled: Boolean,
        partial: Boolean,
        failed: Boolean,
        filesSeen: Int,
        bytesRead: Long,
        matches: Int,
        report: String,
        threats: List<ConfirmedThreatFile>
    ) {
        val threatArray = JSONArray()
        threats.forEach { threat ->
            threatArray.put(
                JSONObject()
                    .put("absolutePath", threat.absolutePath)
                    .put("fileName", threat.fileName)
                    .put("sha256", threat.sha256)
                    .put("sizeBytes", threat.sizeBytes)
                    .put("installedPackageName", threat.installedPackageName ?: JSONObject.NULL)
                    .put("matchedSha256", threat.matchedSha256)
                    .put("matchedEntryName", threat.matchedEntryName ?: JSONObject.NULL)
            )
        }
        getSharedPreferences(PREFS, MODE_PRIVATE).edit()
            .putBoolean(KEY_RUNNING, false)
            .putBoolean(KEY_INTERRUPTED, false)
            .putBoolean(KEY_COMPLETION_PENDING, true)
            .putString(KEY_MODE, mode.name)
            .putBoolean(KEY_INCLUDE_AUDIT, includeAudit)
            .putBoolean(KEY_CANCELLED, cancelled)
            .putBoolean(KEY_PARTIAL, partial)
            .putBoolean(KEY_FAILED, failed)
            .putInt(KEY_FILES_SEEN, filesSeen)
            .putLong(KEY_BYTES_READ, bytesRead)
            .putInt(KEY_MATCHES, matches)
            .putString(KEY_REPORT, report)
            .putString(KEY_THREATS, threatArray.toString())
            .putLong(KEY_COMPLETED_AT, System.currentTimeMillis())
            .apply()
    }

    private fun createChannels() {
        if (Build.VERSION.SDK_INT < 26) return
        val manager = getSystemService(Context.NOTIFICATION_SERVICE) as NotificationManager
        manager.createNotificationChannel(
            NotificationChannel(CHANNEL_ID, "Çeri devam eden taramalar", NotificationManager.IMPORTANCE_LOW)
        )
        manager.createNotificationChannel(
            NotificationChannel(RESULTS_CHANNEL_ID, "Çeri tarama sonuçları", NotificationManager.IMPORTANCE_DEFAULT)
        )
    }

    override fun onDestroy() {
        if (running && !completed) {
            getSharedPreferences(PREFS, MODE_PRIVATE).edit()
                .putBoolean(KEY_RUNNING, false)
                .putBoolean(KEY_INTERRUPTED, true)
                .apply()
        }
        running = false
        serviceInstanceActive = false
        releaseScanWakeLock()
        scanExecutor.shutdownNow()
        super.onDestroy()
    }

    companion object {
        const val ACTION_START = "com.example.cepkalkan.SCAN_START"
        const val ACTION_STOP = "com.example.cepkalkan.SCAN_STOP"
        const val ACTION_PROGRESS = "com.example.cepkalkan.SCAN_PROGRESS"
        const val ACTION_PHASE = "com.example.cepkalkan.SCAN_PHASE"
        const val ACTION_COMPLETED = "com.example.cepkalkan.SCAN_COMPLETED"
        const val EXTRA_MODE = "scan_mode"
        const val EXTRA_INCLUDE_APP_AUDIT = "include_app_audit"
        const val EXTRA_STAGE = "scan_stage"
        const val EXTRA_PROGRESS_TEXT = "progress_text"

        private const val PREFS = "ceri_scan_session"
        private const val KEY_RUNNING = "running"
        private const val KEY_INTERRUPTED = "interrupted"
        private const val KEY_COMPLETION_PENDING = "completion_pending"
        private const val KEY_MODE = "mode"
        private const val KEY_INCLUDE_AUDIT = "include_app_audit"
        private const val KEY_PROGRESS = "progress"
        private const val KEY_CANCELLED = "cancelled"
        private const val KEY_PARTIAL = "partial"
        private const val KEY_FAILED = "failed"
        private const val KEY_FILES_SEEN = "files_seen"
        private const val KEY_BYTES_READ = "bytes_read"
        private const val KEY_MATCHES = "matches"
        private const val KEY_REPORT = "report"
        private const val KEY_THREATS = "threats"
        private const val KEY_COMPLETED_AT = "completed_at"
        private const val CHANNEL_ID = "ceri_scan_foreground"
        private const val RESULTS_CHANNEL_ID = "ceri_scan_results"
        private const val NOTIFICATION_ID = 7435
        private const val MAX_SCAN_WAKE_LOCK_MILLIS = 12L * 60L * 60L * 1000L
        private const val RESULT_NOTIFICATION_ID = 7436
        private const val NOTIFICATION_UPDATE_INTERVAL_MS = 1_500L

        @Volatile private var serviceInstanceActive = false

        fun start(context: Context, mode: DeviceScanMode, includeAppAudit: Boolean) {
            val intent = Intent(context, ScanForegroundService::class.java)
                .setAction(ACTION_START)
                .putExtra(EXTRA_MODE, mode.name)
                .putExtra(EXTRA_INCLUDE_APP_AUDIT, includeAppAudit)
            if (Build.VERSION.SDK_INT >= 26) context.startForegroundService(intent)
            else context.startService(intent)
        }

        fun requestStop(context: Context) {
            runCatching {
                context.startService(
                    Intent(context, ScanForegroundService::class.java).setAction(ACTION_STOP)
                )
            }
        }

        fun isRunning(context: Context): Boolean =
            context.getSharedPreferences(PREFS, Context.MODE_PRIVATE).getBoolean(KEY_RUNNING, false) &&
                serviceInstanceActive

        internal fun readUiState(context: Context): ScanServiceUiState {
            val preferences = context.getSharedPreferences(PREFS, Context.MODE_PRIVATE)
            val storedRunning = preferences.getBoolean(KEY_RUNNING, false)
            val running = storedRunning && serviceInstanceActive
            val interrupted = (storedRunning && !serviceInstanceActive) ||
                preferences.getBoolean(KEY_INTERRUPTED, false)
            if (storedRunning && !serviceInstanceActive) {
                preferences.edit()
                    .putBoolean(KEY_RUNNING, false)
                    .putBoolean(KEY_INTERRUPTED, true)
                    .apply()
            }
            val mode = runCatching {
                DeviceScanMode.valueOf(preferences.getString(KEY_MODE, DeviceScanMode.QUICK.name)!!)
            }.getOrDefault(DeviceScanMode.QUICK)
            return ScanServiceUiState(
                running = running,
                interrupted = interrupted,
                mode = mode,
                includeAppAudit = preferences.getBoolean(KEY_INCLUDE_AUDIT, false),
                progressText = preferences.getString(KEY_PROGRESS, "Tarama devam ediyor…") ?: "Tarama devam ediyor…"
            )
        }

        internal fun consumeCompletedResult(context: Context): CompletedScanResult? {
            val preferences = context.getSharedPreferences(PREFS, Context.MODE_PRIVATE)
            if (!preferences.getBoolean(KEY_COMPLETION_PENDING, false)) return null
            val mode = runCatching {
                DeviceScanMode.valueOf(preferences.getString(KEY_MODE, DeviceScanMode.QUICK.name)!!)
            }.getOrDefault(DeviceScanMode.QUICK)
            val threats = runCatching {
                val array = JSONArray(preferences.getString(KEY_THREATS, "[]"))
                buildList {
                    for (index in 0 until array.length()) {
                        val item = array.getJSONObject(index)
                        val packageName = item.optString("installedPackageName").takeIf { it.isNotBlank() && it != "null" }
                        val entryName = item.optString("matchedEntryName").takeIf { it.isNotBlank() && it != "null" }
                        add(
                            ConfirmedThreatFile(
                                absolutePath = item.optString("absolutePath"),
                                fileName = item.optString("fileName"),
                                sha256 = item.optString("sha256"),
                                sizeBytes = item.optLong("sizeBytes"),
                                installedPackageName = packageName,
                                matchedSha256 = item.optString("matchedSha256"),
                                matchedEntryName = entryName
                            )
                        )
                    }
                }
            }.getOrDefault(emptyList())
            val result = CompletedScanResult(
                mode = mode,
                includeAppAudit = preferences.getBoolean(KEY_INCLUDE_AUDIT, false),
                cancelled = preferences.getBoolean(KEY_CANCELLED, false),
                partial = preferences.getBoolean(KEY_PARTIAL, true),
                failed = preferences.getBoolean(KEY_FAILED, false),
                filesSeen = preferences.getInt(KEY_FILES_SEEN, 0),
                bytesRead = preferences.getLong(KEY_BYTES_READ, 0L),
                matches = preferences.getInt(KEY_MATCHES, 0),
                report = preferences.getString(KEY_REPORT, "Tarama raporu kaydedilemedi.") ?: "Tarama raporu kaydedilemedi.",
                confirmedThreats = threats
            )
            preferences.edit().putBoolean(KEY_COMPLETION_PENDING, false).apply()
            return result
        }
    }
}