package com.example.cepkalkan

import android.app.ActivityManager
import android.app.Notification
import android.app.NotificationChannel
import android.app.NotificationManager
import android.app.PendingIntent
import android.app.Service
import android.content.Context
import android.content.Intent
import android.content.pm.ServiceInfo
import android.os.Build
import android.os.Environment
import android.os.FileObserver
import android.os.IBinder
import android.os.SystemClock
import android.system.Os
import android.system.StructStat
import java.io.File
import java.io.FileInputStream
import java.security.MessageDigest
import java.util.concurrent.ArrayBlockingQueue
import java.util.concurrent.ConcurrentHashMap
import java.util.concurrent.RejectedExecutionException
import java.util.concurrent.ThreadPoolExecutor
import java.util.concurrent.TimeUnit
import java.util.concurrent.atomic.AtomicBoolean

/**
 * Opt-in monitoring of accessible shared Download, Documents, Pictures and DCIM folders.
 * It alerts on rapid file-change bursts but cannot block or roll back system-wide file activity.
 */
class DownloadProtectionService : Service() {
    @Volatile private var running = false
    private val observers = ConcurrentHashMap<String, FileObserver>()
    private val watchedDirectories = ConcurrentHashMap.newKeySet<String>()
    private val pendingPaths = ConcurrentHashMap.newKeySet<String>()
    private val burstDetector = FileActivityBurstDetector()
    private val queueWarningPosted = AtomicBoolean(false)
    private val yaraScopeNoticePosted = AtomicBoolean(false)
    // A bounded queue prevents bursts of filesystem events from retaining an
    // unbounded number of file paths and delayed scan tasks in memory.
    private val worker = ThreadPoolExecutor(
        1,
        1,
        0L,
        TimeUnit.MILLISECONDS,
        ArrayBlockingQueue(MAX_PENDING_TASKS),
        { task ->
            Thread({
                if (ScanTuning.isLowResourceDevice(applicationContext)) {
                    runCatching {
                        android.os.Process.setThreadPriority(android.os.Process.THREAD_PRIORITY_BACKGROUND)
                    }
                }
                task.run()
            }, "Ceri-FileMonitor").apply { isDaemon = true }
        },
        ThreadPoolExecutor.AbortPolicy()
    )

    override fun onBind(intent: Intent?): IBinder? = null

    override fun onCreate() {
        super.onCreate()
        startForegroundCompat()
    }

    override fun onStartCommand(intent: Intent?, flags: Int, startId: Int): Int {
        when (intent?.action) {
            ACTION_STOP -> stopMonitoring()
            ACTION_START, null -> startMonitoring()
        }
        return START_STICKY
    }

    private fun startMonitoring() {
        if (running) return
        val roots = monitoredRoots()
        if (roots.isEmpty()) {
            postStatus("Ortak dosya klasörlerine erişilemiyor. Depolama iznini kontrol et.")
            stopSelf()
            return
        }
        running = true
        yaraScopeNoticePosted.set(false)
        getSharedPreferences(PREFS, MODE_PRIVATE).edit().putBoolean(KEY_RUNNING, true).apply()
        roots.forEach { watchTree(it, depth = 0) }
        if (observers.isEmpty()) {
            running = false
            getSharedPreferences(PREFS, MODE_PRIVATE).edit().putBoolean(KEY_RUNNING, false).apply()
            postStatus("Ortak dosya klasörleri izlenemedi.")
            stopSelf()
            return
        }
        updateForegroundText("Ortak dosya klasörleri izleniyor · " + observers.size + " klasör")
    }

    private fun monitoredRoots(): List<File> {
        val result = linkedMapOf<String, File>()
        fun add(candidate: File?) {
            if (candidate == null) return
            runCatching {
                val canonical = candidate.canonicalFile
                if (canonical.isDirectory && canonical.canRead()) result.putIfAbsent(canonical.path, canonical)
            }
        }
        val publicDirectories = listOf(
            Environment.DIRECTORY_DOWNLOADS,
            Environment.DIRECTORY_DOCUMENTS,
            Environment.DIRECTORY_PICTURES,
            Environment.DIRECTORY_DCIM
        )
        publicDirectories.forEach { directory ->
            add(Environment.getExternalStoragePublicDirectory(directory))
        }
        applicationContext.getExternalFilesDirs(null).filterNotNull().forEach { appDir ->
            var root = appDir
            repeat(4) { root = root.parentFile ?: root }
            publicDirectories.forEach { directory -> add(File(root, directory)) }
        }
        return result.values.toList()
    }

    private fun watchTree(directory: File, depth: Int) {
        if (!running || depth > MAX_DIRECTORY_DEPTH || watchedDirectories.size >= MAX_WATCHED_DIRECTORIES) return
        val canonical = runCatching { directory.canonicalFile }.getOrNull() ?: return
        if (!canonical.isDirectory || !canonical.canRead()) return
        val path = canonical.path
        if (!watchedDirectories.add(path)) return

        val mask = FileObserver.CLOSE_WRITE or FileObserver.MOVED_TO or FileObserver.MOVED_FROM or
            FileObserver.DELETE or FileObserver.CREATE
        val observer = object : FileObserver(path, mask) {
            override fun onEvent(event: Int, relativePath: String?) {
                if (!running || relativePath.isNullOrBlank()) return
                val target = File(canonical, relativePath)
                if ((event and IN_ISDIR) != 0) {
                    if ((event and (FileObserver.CREATE or FileObserver.MOVED_TO)) != 0) {
                        submitWorkerTask { watchTree(target, depth + 1) }
                    }
                    return
                }
                if ((event and (FileObserver.CLOSE_WRITE or FileObserver.MOVED_TO or
                        FileObserver.MOVED_FROM or FileObserver.DELETE)) != 0
                ) {
                    val activityPath = runCatching { target.canonicalPath }.getOrDefault(target.absolutePath)
                    if (burstDetector.record(activityPath, SystemClock.elapsedRealtime())) {
                        notifyBulkFileActivity()
                    }
                }
                if ((event and (FileObserver.CLOSE_WRITE or FileObserver.MOVED_TO)) != 0) {
                    enqueueCandidate(target)
                }
            }
        }
        observers[path] = observer
        observer.startWatching()

        if (depth < MAX_DIRECTORY_DEPTH) {
            canonical.listFiles()?.filter { it.isDirectory && !it.name.startsWith(".") }
                ?.take(MAX_CHILD_DIRECTORIES)
                ?.forEach { watchTree(it, depth + 1) }
        }
    }

    private fun enqueueCandidate(file: File) {
        if (!isCandidateExtension(file.extension)) return
        val path = runCatching { file.canonicalPath }.getOrNull() ?: return
        if (!pendingPaths.add(path)) return
        if (pendingPaths.size > MAX_PENDING_CANDIDATES) {
            pendingPaths.remove(path)
            warnQueueSaturated()
            return
        }
        val accepted = submitWorkerTask { inspectCandidate(file, path) }
        if (!accepted) pendingPaths.remove(path)
    }

    /** Submit work to the bounded monitor queue without letting overload crash FileObserver. */
    private fun submitWorkerTask(task: () -> Unit): Boolean {
        if (!running) return false
        if (worker.queue.size <= MAX_PENDING_TASKS / 2) {
            queueWarningPosted.set(false)
        }
        return try {
            worker.execute {
                try {
                    task()
                } finally {
                    if (worker.queue.size <= MAX_PENDING_TASKS / 2) {
                        queueWarningPosted.set(false)
                    }
                }
            }
            true
        } catch (_: RejectedExecutionException) {
            warnQueueSaturated()
            false
        }
    }

    /** Notify once per congestion period; the flag is reset as the queue drains. */
    private fun warnQueueSaturated() {
        if (!queueWarningPosted.compareAndSet(false, true)) return
        postStatus("Dosya izleme kuyruğu dolu. Yoğunluk nedeniyle bazı yeni dosyalar incelenemedi.")
    }

    private fun inspectCandidate(file: File, path: String) {
        try {
            Thread.sleep(500)
            if (!running || !file.isFile || !file.canRead()) return
            val stableFingerprint = fileFingerprint(file) ?: return
            val sizeBefore = file.length()
            if (sizeBefore !in 1..MAX_FILE_BYTES) return
            Thread.sleep(350)
            if (!running || fileFingerprint(file) != stableFingerprint) return

            val digest = sha256(file, stableFingerprint) ?: return
            val known = ThreatHashStore.loadForThreatDetection(filesDir)
            val knownThreat = KnownThreatHashPolicy.matches(digest, known)

            val lowResourceMode = ScanTuning.isLowResourceDevice(applicationContext)
            val yaraResult = if (YaraNativeEngine.isCandidate(file)) {
                YaraNativeEngine.scanFile(
                    applicationContext, file, digest, lowResourceMode = lowResourceMode
                )
            } else null
            if (fileFingerprint(file) != stableFingerprint) return
            val yaraError = yaraResult?.error?.takeIf { it.isNotBlank() }
            val yaraMatches = yaraResult?.matches
                ?.filterNot { it.severity.equals("test", ignoreCase = true) }
                .orEmpty()
            if (yaraResult?.skippedReason != null && yaraScopeNoticePosted.compareAndSet(false, true)) {
                updateForegroundText(
                    "Kaynak koruması: büyük aday SHA-256 ile kontrol edildi; YARA-X boyut sınırı nedeniyle atlandı."
                )
            }

            if (!running || fileFingerprint(file) != stableFingerprint) return
            val apkAssessment = if (file.extension.equals("apk", true) && !knownThreat) {
                runCatching { ApkThreatAnalyzer.assess(applicationContext, file, digest, known) }.getOrNull()
            } else null
            if (!running || fileFingerprint(file) != stableFingerprint) return

            val alerts = mutableListOf<String>()
            if (knownThreat) alerts += "SHA-256 bilinen tehdit listesiyle eşleşti"
            yaraMatches.forEach { alerts += "YARA: " + it.ruleName }
            if (yaraError != null) alerts += "YARA-X taraması doğrulanamadı: " + yaraError.take(180)
            when (apkAssessment?.verdict) {
                ApkVerdict.SUSPICIOUS -> alerts += "APK yüksek risk sinyali: " + apkAssessment.riskReasons.joinToString("; ")
                ApkVerdict.REVIEW -> alerts += "APK inceleme önerisi: " + apkAssessment.riskReasons.joinToString("; ")
                else -> Unit
            }
            if (alerts.isNotEmpty()) notifyFinding(file.name, knownThreat, alerts)
        } catch (_: Exception) {
            // A transient file-provider error must not stop the folder monitor.
        } finally {
            pendingPaths.remove(path)
        }
    }

    private fun fileFingerprint(file: File): String? = runCatching {
        val stat: StructStat = Os.stat(file.absolutePath)
        val modifiedMillis = if (Build.VERSION.SDK_INT >= 27) {
            stat.st_mtim.tv_sec * 1000L + stat.st_mtim.tv_nsec / 1_000_000L
        } else {
            stat.st_mtime * 1000L
        }
        "${stat.st_size}|${modifiedMillis}|${stat.st_ino}|${stat.st_ctime}"
    }.getOrNull()

    private fun sha256(file: File, expectedFingerprint: String): String? = runCatching {
        if (!running || Thread.currentThread().isInterrupted ||
            fileFingerprint(file) != expectedFingerprint
        ) return null
        val digest = MessageDigest.getInstance("SHA-256")
        val buffer = ByteArray(1024 * 1024)
        FileInputStream(file).use { input ->
            while (true) {
                if (!running || Thread.currentThread().isInterrupted) return null
                val count = input.read(buffer)
                if (count < 0) break
                if (count > 0) digest.update(buffer, 0, count)
            }
        }
        if (!running || fileFingerprint(file) != expectedFingerprint) return null
        digest.digest().joinToString("") { "%02x".format(it) }
    }.getOrNull()

    private fun isCandidateExtension(extension: String): Boolean =
        extension.lowercase() in CANDIDATE_EXTENSIONS

    private fun startForegroundCompat() {
        val manager = getSystemService(Context.NOTIFICATION_SERVICE) as NotificationManager
        if (Build.VERSION.SDK_INT >= 26) {
            manager.createNotificationChannel(
                NotificationChannel(CHANNEL, "Çeri dosya koruması", NotificationManager.IMPORTANCE_LOW)
            )
        }
        val openApp = PendingIntent.getActivity(
            this,
            0,
            Intent(this, MainActivity::class.java),
            PendingIntent.FLAG_UPDATE_CURRENT or if (Build.VERSION.SDK_INT >= 23) PendingIntent.FLAG_IMMUTABLE else 0
        )
        val builder = if (Build.VERSION.SDK_INT >= 26) Notification.Builder(this, CHANNEL) else {
            @Suppress("DEPRECATION")
            Notification.Builder(this)
        }
        val notification = builder
            .setSmallIcon(android.R.drawable.stat_sys_warning)
            .setContentTitle("Çeri dosya koruması")
            .setContentText("İndirilenler, belgeler ve fotoğraf klasörleri izleniyor.")
            .setContentIntent(openApp)
            .setOngoing(true)
            .build()

        if (Build.VERSION.SDK_INT >= 34) {
            startForeground(NOTIFICATION_ID, notification, ServiceInfo.FOREGROUND_SERVICE_TYPE_SPECIAL_USE)
        } else {
            startForeground(NOTIFICATION_ID, notification)
        }
    }

    private fun updateForegroundText(message: String) {
        val manager = getSystemService(Context.NOTIFICATION_SERVICE) as NotificationManager
        val builder = if (Build.VERSION.SDK_INT >= 26) Notification.Builder(this, CHANNEL) else {
            @Suppress("DEPRECATION")
            Notification.Builder(this)
        }
        manager.notify(
            NOTIFICATION_ID,
            builder.setSmallIcon(android.R.drawable.stat_sys_warning)
                .setContentTitle("Çeri dosya koruması")
                .setContentText(message)
                .setOngoing(true)
                .build()
        )
    }

    private fun postStatus(message: String) {
        val manager = getSystemService(Context.NOTIFICATION_SERVICE) as NotificationManager
        if (Build.VERSION.SDK_INT >= 26) {
            manager.createNotificationChannel(
                NotificationChannel(FINDINGS_CHANNEL, "Çeri indirme uyarıları", NotificationManager.IMPORTANCE_DEFAULT)
            )
        }
        val builder = if (Build.VERSION.SDK_INT >= 26) Notification.Builder(this, FINDINGS_CHANNEL) else {
            @Suppress("DEPRECATION")
            Notification.Builder(this)
        }
        manager.notify(
            (System.currentTimeMillis() and 0x7fffffff).toInt(),
            builder.setSmallIcon(android.R.drawable.stat_sys_warning)
                .setContentTitle("Çeri")
                .setContentText(message)
                .setAutoCancel(true)
                .build()
        )
    }

    private fun notifyFinding(fileName: String, knownThreat: Boolean, alerts: List<String>) {
        val manager = getSystemService(Context.NOTIFICATION_SERVICE) as NotificationManager
        if (Build.VERSION.SDK_INT >= 26) {
            manager.createNotificationChannel(
                NotificationChannel(FINDINGS_CHANNEL, "Çeri indirme uyarıları", NotificationManager.IMPORTANCE_HIGH)
            )
        }
        val builder = if (Build.VERSION.SDK_INT >= 26) Notification.Builder(this, FINDINGS_CHANNEL) else {
            @Suppress("DEPRECATION")
            Notification.Builder(this)
        }
        val title = if (knownThreat) "Çeri: Bilinen tehdit bulundu" else "Çeri: İndirilen dosya incelenmeli"
        manager.notify(
            fileName.hashCode() xor System.currentTimeMillis().toInt(),
            builder.setSmallIcon(android.R.drawable.stat_sys_warning)
                .setContentTitle(title)
                .setContentText(fileName.take(110))
                .setStyle(Notification.BigTextStyle().bigText(alerts.joinToString("\n")))
                .setAutoCancel(true)
                .build()
        )
    }

    private fun notifyBulkFileActivity() {
        val manager = getSystemService(Context.NOTIFICATION_SERVICE) as NotificationManager
        if (Build.VERSION.SDK_INT >= 26) {
            manager.createNotificationChannel(
                NotificationChannel(FINDINGS_CHANNEL, "Çeri dosya güvenliği uyarıları", NotificationManager.IMPORTANCE_HIGH)
            )
        }
        val builder = if (Build.VERSION.SDK_INT >= 26) Notification.Builder(this, FINDINGS_CHANNEL) else {
            @Suppress("DEPRECATION")
            Notification.Builder(this)
        }
        manager.notify(
            (System.currentTimeMillis() and 0x7fffffff).toInt(),
            builder.setSmallIcon(android.R.drawable.stat_sys_warning)
                .setContentTitle("Çeri: Olağandışı toplu dosya değişikliği")
                .setContentText("Kısa sürede çok sayıda dosya değiştirildi veya silindi. Bu durum fidye yazılımı davranışına benzeyebilir.")
                .setStyle(Notification.BigTextStyle().bigText(
                    "İzlenen ortak klasörlerde kısa sürede çok sayıda farklı dosyada yazma, taşıma veya silme olayı algılandı. " +
                        "Bu bir erken uyarıdır; tek başına zararlı yazılım kanıtı değildir. Çeri dosya işlemlerini durduramaz veya geri alamaz."
                ))
                .setAutoCancel(true)
                .build()
        )
    }

    private fun stopMonitoring() {
        running = false
        observers.values.forEach { runCatching { it.stopWatching() } }
        observers.clear()
        watchedDirectories.clear()
        pendingPaths.clear()
        queueWarningPosted.set(false)
        getSharedPreferences(PREFS, MODE_PRIVATE).edit().putBoolean(KEY_RUNNING, false).apply()
        stopForeground(STOP_FOREGROUND_REMOVE)
        stopSelf()
    }

    override fun onDestroy() {
        stopMonitoring()
        worker.shutdownNow()
        super.onDestroy()
    }

    companion object {
        const val ACTION_START = "com.example.cepkalkan.DOWNLOAD_GUARD_START"
        const val ACTION_STOP = "com.example.cepkalkan.DOWNLOAD_GUARD_STOP"
        private const val PREFS = "ceri_download_monitor"
        private const val KEY_RUNNING = "running"
        private const val CHANNEL = "ceri_download_monitor"
        private const val FINDINGS_CHANNEL = "ceri_download_findings"
        private const val NOTIFICATION_ID = 7431
        private const val MAX_FILE_BYTES = 256L * 1024L * 1024L
        private const val MAX_PENDING_TASKS = 128
        private const val MAX_PENDING_CANDIDATES = 96
        private const val IN_ISDIR = 0x40000000
        private const val MAX_DIRECTORY_DEPTH = 6
        private const val MAX_WATCHED_DIRECTORIES = 512
        private const val MAX_CHILD_DIRECTORIES = 256
        private val CANDIDATE_EXTENSIONS = setOf(
            "apk", "apks", "xapk", "zip", "jar", "dex", "so", "elf", "exe", "msi", "bin", "sh"
        )

        @Suppress("DEPRECATION")
        fun isRunning(context: Context): Boolean {
            val manager = context.getSystemService(Context.ACTIVITY_SERVICE) as ActivityManager
            val active = runCatching {
                manager.getRunningServices(Int.MAX_VALUE).any {
                    it.service.className == DownloadProtectionService::class.java.name
                }
            }.getOrDefault(false)
            if (!active) {
                context.getSharedPreferences(PREFS, Context.MODE_PRIVATE)
                    .edit().putBoolean(KEY_RUNNING, false).apply()
            }
            return active
        }
    }
}
