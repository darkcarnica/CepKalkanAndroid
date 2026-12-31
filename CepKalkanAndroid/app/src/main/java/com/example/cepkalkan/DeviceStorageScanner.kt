package com.example.cepkalkan

import android.content.Context
import android.content.pm.PackageManager
import android.os.Environment
import android.os.Debug
import android.os.Process
import android.app.ActivityManager
import android.os.Build
import android.os.storage.StorageManager
import android.os.SystemClock
import android.system.ErrnoException
import android.system.Os
import android.system.OsConstants
import android.system.StructStat
import java.io.File
import java.io.FileInputStream
import java.io.IOException
import java.security.MessageDigest
import java.util.ArrayDeque
import java.util.Locale
import java.util.concurrent.Future
import java.util.concurrent.LinkedBlockingQueue
import java.util.concurrent.ThreadPoolExecutor
import java.util.concurrent.TimeUnit
import java.util.concurrent.atomic.AtomicInteger
import java.util.concurrent.atomic.AtomicLong

private const val DEVICE_SCAN_MAX_FINDINGS = 150
private const val DEVICE_SCAN_MAX_COVERAGE_DIAGNOSTICS = 512

private fun formatScanBytes(bytes: Long): String {
    val safeBytes = bytes.coerceAtLeast(0L)
    return when {
        safeBytes < 1024L -> "$safeBytes bayt"
        safeBytes < 1024L * 1024L -> String.format(Locale.ROOT, "%.1f KB", safeBytes / 1024.0)
        else -> String.format(Locale.ROOT, "%.2f MB", safeBytes / (1024.0 * 1024.0))
    }
}

enum class DeviceScanStage { COUNTING, SCANNING }

data class DeviceScanProgress(
    val stage: DeviceScanStage,
    val filesDone: Int,
    val totalFiles: Int,
    val bytesDone: Long,
    val totalBytes: Long,
    val percent: Int?,
    val bytesPerSecond: Long,
    val filesPerSecond: Long,
    val cpuPercentTotal: Int,
    val cpuPercentOneCore: Int,
    val memoryPssMb: Int,
    val memoryPercentRam: Int,
    val cpuCores: Int,
    val etaMillis: Long?,
    val elapsedMillis: Long,
    val appsDone: Int,
    val appsTotal: Int,
    val workerCount: Int = 1,
    val hashBufferMb: Int = 2,
    val memoryBudgetPercent: Int = ScanTuning.MEMORY_BUDGET_PERCENT,
    val apkPathsDiscovered: Int = 0,
    val apkPathsProcessed: Int = 0,
    val apkPathsSha256Verified: Int = 0,
    val filesSha256Verified: Int = 0,
    val yaraFilesScanned: Int = 0,
    val yaraCacheHits: Int = 0,
    val yaraFilesInProgress: Int = 0,
    val yaraArchiveEntriesScanned: Int = 0,
    val yaraBytesProcessed: Long = 0L,
    val yaraCachedArchiveEntriesRepresented: Int = 0,
    val yaraCachedContentBytesRepresented: Long = 0L
)

data class ConfirmedThreatFile(
    val absolutePath: String,
    val fileName: String,
    val sha256: String,
    val sizeBytes: Long,
    val installedPackageName: String? = null,
    val matchedSha256: String = sha256,
    val matchedEntryName: String? = null
)

data class DeviceScanSummary(
    val mode: DeviceScanMode,
    val filesSeen: Int,
    val filesHashed: Int,
    val filesSkippedQuick: Int,
    val appsSeen: Int,
    val appsHashed: Int,
    val cacheHits: Int,
    val matches: Int,
    val apkThreats: Int,
    val apkSuspicious: Int,
    val apkReview: Int,
    val apkNoKnownThreat: Int,
    val apkUnverified: Int,
    val reviewExtensions: Int,
    val yaraRuleMatches: Int,
    val yaraScanErrors: Int,
    val readErrors: Int,
    val contentBytesRead: Long,
    val discoveredBytes: Long,
    val elapsedMillis: Long,
    val storageInventoryComplete: Boolean,
    val storageVolumes: List<String>,
    val cancelled: Boolean,
    val findings: List<String>,
    val workerCount: Int = 1,
    val hashBufferMb: Int = 2,
    val memoryBudgetPercent: Int = ScanTuning.MEMORY_BUDGET_PERCENT,
    val preinstalledSystemApks: Int = 0,
    val systemApksSkippedQuick: Int = 0,
    val storeInstalledAppsSkipped: Int = 0,
    val preinstalledSystemApksHashed: Int = 0,
    val storeInstalledAppsHashed: Int = 0,
    val verifiedSamsungUpdatedApksHashed: Int = 0,
    val lowResourceProfile: Boolean = false,
    val yaraCoverageIncompleteCount: Int = 0,
    val directoryAccessErrors: Int = 0,
    val accessDeniedErrors: Int = 0,
    val ioReadErrors: Int = 0,
    val changedFileErrors: Int = 0,
    val otherReadErrors: Int = 0,
    val quickExcludedDirectoryCount: Int = 0,
    val quickExcludedDirectoryExamples: List<String> = emptyList(),
    val installedApkPathsDiscovered: Int = 0,
    val installedApkSourceErrors: Int = 0,
    val installedApkSplitEnumerationErrors: Int = 0,
    val coverageDiagnostics: List<String> = emptyList(),
    val coverageDiagnosticsOmitted: Int = 0,
    val confirmedThreats: List<ConfirmedThreatFile> = emptyList(),
    val appsProcessed: Int = 0,
    val apkPathsProcessed: Int = 0,
    val yaraFilesScanned: Int = 0,
    val yaraCacheHits: Int = 0,
    val yaraArchiveEntriesScanned: Int = 0,
    val yaraBytesProcessed: Long = 0L,
    val yaraCachedArchiveEntriesRepresented: Int = 0,
    val yaraCachedContentBytesRepresented: Long = 0L
) {
    val isPartial: Boolean
        get() = cancelled || !storageInventoryComplete || readErrors > 0 ||
            yaraScanErrors > 0 || yaraCoverageIncompleteCount > 0 ||
            installedApkSourceErrors > 0 || installedApkSplitEnumerationErrors > 0 ||
            directoryAccessErrors > 0 ||
            filesSkippedQuick > 0 || systemApksSkippedQuick > 0 || storeInstalledAppsSkipped > 0 ||
            quickExcludedDirectoryCount > 0

    fun report(): String = buildString {
        appendLine(if (cancelled) "Tarama kullanıcı tarafından durduruldu" else if (isPartial) "Tarama tamamlandı; kapsamın bir bölümü doğrulanamadı" else "Erişilebilir depolama taraması tamamlandı")
        appendLine("Tarama türü: " + if (mode == DeviceScanMode.QUICK) "HIZLI" else "DERİN")
        appendLine("Not: Dosya ve veri sayaçları bu modda gerçekten dolaşılan depolama kapsamını gösterir.")
        appendLine("Yüklü uygulama: $appsSeen")
        appendLine("Uygulama envanterinden geçirilen paket: $appsProcessed/$appsSeen")
        appendLine("İşleme alınan kurulu APK kaynak/split yolu: $apkPathsProcessed/$installedApkPathsDiscovered")
        appendLine("Depolamada bulunan dosya: $filesSeen")
        appendLine("SHA-256 doğrulanan depolama dosyası: $filesHashed")
        appendLine("SHA-256 doğrulanan kurulu APK kaynağı/split: $appsHashed")
        appendLine("Sistem APK kaynağı/split toplamı: $preinstalledSystemApks")
        appendLine("Hızlı modda atlanan önceden yüklenmiş sistem uygulaması (paket): $systemApksSkippedQuick")
        appendLine("Hızlı modda güvenilir mağaza kaynağı nedeniyle atlanan uygulama: $storeInstalledAppsSkipped")
        appendLine("SHA-256 + YARA-X kontrol edilen sistem APK kaynağı/split: $preinstalledSystemApksHashed")
        appendLine("SHA-256 kontrol edilen mağaza kaynaklı APK/split: $storeInstalledAppsHashed")
        appendLine("Doğrulanmış Samsung güncellemesi APK kaynak/split kontrolü: $verifiedSamsungUpdatedApksHashed")
        appendLine("Mağaza kaynağı veya Samsung imzası temiz garantisi değildir; bilinen zararlı SHA-256 eşleşmesi tüm kaynaklarda tehdit sayılır.")
        appendLine("Keşfedilen kurulu APK kaynak/split yolu: $installedApkPathsDiscovered")
        appendLine("Eksik/okunamayan kurulu APK ana kaynağı: $installedApkSourceErrors")
        appendLine("Split APK listesi alınamayan uygulama: $installedApkSplitEnumerationErrors")
        appendLine("Toplam SHA-256 doğrulaması: ${filesHashed + appsHashed}")
        appendLine("Önceki SHA-256 önbelleğinden yeniden kullanılan kayıt (dosya + APK): $cacheHits")
        appendLine("Tarama kapsamında keşfedilen veri: ${discoveredBytes / (1024L * 1024L)} MB")
        appendLine("Bu taramada SHA-256/başlık kontrolü için okunan veri: ${formatScanBytes(contentBytesRead)}")
        appendLine("Not: YARA-X dosya/arşiv içeriği taraması bu okuma sayacına dahil değildir.")
        appendLine("Bilinen tehdit eşleşmesi: $matches")
        appendLine("YARA-X: " + YaraNativeEngine.status())
        appendLine("YARA-X tarama hatası: $yaraScanErrors")
        appendLine("YARA-X yeni dosya tarama çağrısı: $yaraFilesScanned")
        appendLine("YARA-X önbelleğinden yeniden kullanılan ham sonuç: $yaraCacheHits")
        appendLine("YARA-X bu taramada yeni incelenen arşiv girdisi: $yaraArchiveEntriesScanned")
        appendLine("YARA-X bu taramada işlenen içerik verisi: ${formatScanBytes(yaraBytesProcessed)}")
        appendLine("YARA-X önbelleğinden kapsamı temsil edilen arşiv girdisi: $yaraCachedArchiveEntriesRepresented")
        appendLine("YARA-X önbelleğinden kapsamı temsil edilen içerik verisi: ${formatScanBytes(yaraCachedContentBytesRepresented)}")
        appendLine("Toplam dosya/metadata hatası: $readErrors")
        appendLine("İzin reddi: $accessDeniedErrors")
        appendLine("G/Ç (I/O) hatası: $ioReadErrors")
        appendLine("Tarama sırasında değişen dosya: $changedFileErrors")
        appendLine("Diğer sınıflandırılmış okuma hatası: $otherReadErrors")
        appendLine("Klasör dolaşımı/erişim hatası: $directoryAccessErrors")
        appendLine("Not: İzin/G/Ç/değişen/diğer sayaçları toplam dosya/metadata hata sayacının alt sınıflandırmalarıdır. Klasör erişim sayacı aynı olayı ayrıca sayabilir; bu sayaçları toplayarak benzersiz hata sayısı elde etmeyin.")
        appendLine("Not: YARA-X hata sayısı ile kısmi kapsam sayısı aynı dosya için birlikte artabilir; bu iki sayacın toplamı benzersiz dosya sayısı değildir.")
        if (findings.size >= DEVICE_SCAN_MAX_FINDINGS) appendLine("Not: Ayrıntı listesi için $DEVICE_SCAN_MAX_FINDINGS kayıtlık üst sınır kullanılır; sayaçlar toplamı gösterir.")
        appendLine("Geçen süre: ${elapsedMillis / 1000L} saniye")
        if (mode == DeviceScanMode.QUICK && quickExcludedDirectoryCount > 0) {
            appendLine("Hızlı modda alt içeriği dolaşılmayan medya klasörü: $quickExcludedDirectoryCount")
            appendLine("KAPSAM UYARISI: Hızlı mod medya klasörlerinin altındaki dosyaları saymadı veya incelemedi; tam depolama kapsamı için DERİN tarama gerekir.")
            quickExcludedDirectoryExamples.take(8).forEach { appendLine("Hızlı modda atlanan klasör: $it") }
        }
        if (mode == DeviceScanMode.QUICK && filesSkippedQuick > 0) {
            appendLine("Hızlı modda tam içerik kontrolü yapılmayan sıradan dosya: $filesSkippedQuick")
            appendLine("KAPSAM UYARISI: Hızlı modda içerik kontrolü atlanan dosyalar temiz kabul edilmedi.")
        }
        if (mode == DeviceScanMode.QUICK && (systemApksSkippedQuick > 0 || storeInstalledAppsSkipped > 0)) {
            appendLine("KAPSAM UYARISI: Hızlı modda APK içeriği/hash kontrolü atlanan uygulama paketleri temiz kabul edilmedi.")
        }
        if (yaraCoverageIncompleteCount > 0) {
            appendLine("KAPSAM UYARISI: $yaraCoverageIncompleteCount dosya/arşiv YARA-X tarafından bütünüyle incelenemedi. Bu öğeler temiz kabul edilmedi.")
        }
        if (!storageInventoryComplete) {
            appendLine("KAPSAM UYARISI: Android'in erişime açtığı dosya ağacının tamamı dolaşılamadı. Tarama temiz olarak değerlendirilmemelidir.")
        }
        if (readErrors > 0 || yaraScanErrors > 0) {
            appendLine("KAPSAM UYARISI: Okunamayan veya analiz edilemeyen içerik var. Bu içerikler temiz kabul edilmedi.")
        }
        if (installedApkSourceErrors > 0 || installedApkSplitEnumerationErrors > 0) {
            appendLine("KAPSAM UYARISI: Kurulu APK ana kaynağı veya split listesi eksik/okunamıyor; bu uygulama paketleri tam doğrulanmış ya da temiz kabul edilmedi.")
        }
        if (directoryAccessErrors > 0 && storageInventoryComplete) {
            appendLine("KAPSAM UYARISI: Klasör dolaşımı/erişim hatası kaydedildi; depolama envanteri tamamlanmış kabul edilmedi.")
        }
        if (lowResourceProfile) {
            appendLine("Düşük kaynak profili etkin; işlemci ve bellek güvenliği için dinamik kaynak yönetimi kullanıldı.")
        }
        val threats = confirmedThreats.distinctBy { Triple(it.absolutePath, it.matchedSha256, it.matchedEntryName) }
        if (threats.isNotEmpty()) {
            appendLine()
            appendLine("DOĞRULANMIŞ TEHDİTLER")
            threats.forEach { threat ->
                appendLine("TEHDİT: ${threat.fileName}${threat.matchedEntryName?.let { "!/$it" } ?: ""} · ${threat.sizeBytes} bayt · eşleşen SHA-256 ${threat.matchedSha256}")
                appendLine("Konum: ${threat.absolutePath}")
            }
        } else if (isPartial) {
            appendLine("KAPSAM SINIRLI: Erişilebilen ve analiz edilebilen içerikte doğrulanmış zararlı SHA-256 eşleşmesi bulunmadı; okunamayan, atlanan veya kısmi analizli içerik temiz kabul edilmedi.")
        } else {
            appendLine("Doğrulanmış zararlı SHA-256 eşleşmesi bulunmadı.")
        }
        appendLine()
        appendLine("Not: Temiz dosyalar, sıradan izinler ve düşük güvenli YARA eşleşmeleri ana kullanıcı raporunda gösterilmez. Şifreli, bozuk, desteklenmeyen veya erişilemeyen içerik varsa tarama kapsamı kısmi kabul edilir.")
        val legacyCoverageDetails = findings.filter {
            it.startsWith("YARA-X KAPSAM NOTU:") ||
                it.startsWith("YARA-X TARAMA HATASI:") ||
                it.startsWith("ERİŞİM HATASI:") ||
                it.startsWith("KLASÖR TARAMA SIRASINDA KAYBOLDU:") ||
                it.startsWith("GİRDİ TARAMA SIRASINDA KAYBOLDU:") ||
                it.startsWith("BAĞLANTI HEDEFİ TARAMA SIRASINDA KAYBOLDU:") ||
                it.startsWith("BAĞLANTI HEDEFİ ÇÖZÜMLENEMEDİ:") ||
                it.startsWith("SEMBOLİK BAĞLANTI") ||
                it.startsWith("KLASÖR DOLAŞIM HATASI:") ||
                it.startsWith("GİRDİ METADATA HATASI:") ||
                it.startsWith("DOSYA/KLASÖR YOLU GÜVENLİK SINIRI:")
        }
        val coverageDetails = (coverageDiagnostics + legacyCoverageDetails).distinct()
        if (coverageDetails.isNotEmpty() || coverageDiagnosticsOmitted > 0) {
            appendLine()
            appendLine("KAPSAM TANILAMA AYRINTILARI")
            coverageDetails.forEach { appendLine(it) }
            if (coverageDiagnosticsOmitted > 0) {
                appendLine("Bellek sınırı nedeniyle kaydedilemeyen kapsam tanılama ayrıntısı: $coverageDiagnosticsOmitted")
            }
        }
        appendLine("Kapsam: Android'in erişime açtığı dahili/harici ortak depolama ve görünür kurulu APK kaynakları. Diğer uygulamaların özel verileri ve Android'in koruduğu alanlar kapsam dışıdır.")
    }
}

internal object ScanFindingPolicy {
    private const val EXACT_INSTALLED_COPY_NOTE =
        "APK'nin paket adı, güncel imza sertifikası kümesi ve dosyanın SHA-256 değeri kurulu APK kaynak/split dosyasıyla birebir eşleşti."
    private const val EXACT_COPY_NOTE_END =
        "Bu bir güvenlik garantisi değildir; APK risk değerlendirmesi devam eder."
    private const val COVERAGE_AFTER_EXACT_COPY = ". YARA-X "

    /** Low-confidence review/test correlations remain internal telemetry, not user threat findings. */
    fun shouldShowYaraMatch(severity: String): Boolean {
        val normalized = severity.trim().lowercase(java.util.Locale.ROOT)
        return normalized == "high" || normalized == "critical"
    }

    /**
     * The exact installed-APK-copy note is an informational suppression explanation,
     * not incomplete scan coverage. Preserve any real archive/coverage note appended after it.
     */
    fun coverageReasonForReport(reason: String): String? {
        if (!reason.startsWith(EXACT_INSTALLED_COPY_NOTE)) return reason
        val appendedCoverage = reason.indexOf(COVERAGE_AFTER_EXACT_COPY)
        if (appendedCoverage >= 0) {
            return reason.substring(appendedCoverage + 2).takeIf { it.isNotBlank() }
        }
        if (reason.contains(EXACT_COPY_NOTE_END)) return null
        return null
    }
}

object DeviceStorageScanner {
    private const val PROGRESS_INTERVAL_MS = 400L
    private const val HEADER_BUFFER_SIZE = 16
    private const val MAX_FINDINGS = DEVICE_SCAN_MAX_FINDINGS


    private val reviewExtensions = setOf(".apks", ".xapk", ".dex", ".jar", ".sh", ".js", ".exe", ".bat", ".ps1", ".so", ".bin", ".zip", ".rar", ".7z")
    private val hexChars = "0123456789abcdef".toCharArray()

    private data class HashOutcome(
        val hash: String?,
        val complete: Boolean,
        val bytesRead: Long,
        val executableHeader: Boolean,
        val yaraResult: YaraScanResult = YaraScanResult(emptyList()),
        val yaraCachePayload: YaraScanResult? = null,
        val yaraCacheHit: Boolean = false
    )
    private data class YaraWorkOutcome(
        val result: YaraScanResult,
        val rawCachePayload: YaraScanResult? = null,
        val cacheHit: Boolean = false
    )
    private data class HashWorkerResources(
        val digest: MessageDigest,
        val buffer: ByteArray,
        val prefix: ByteArray = ByteArray(4)
    )

    /**
     * Scans until all Android-accessible entries have been visited or the caller cancels.
     * Elapsed time is reported for telemetry only; there is no app-defined scan deadline.
     */
    fun scan(
        context: Context,
        isCancelled: () -> Boolean = { false },
        mode: DeviceScanMode = DeviceScanMode.QUICK,
        onProgress: (DeviceScanProgress) -> Unit = {}
    ): DeviceScanSummary {
        val startedAt = SystemClock.elapsedRealtime()
        val knownHashes = ThreatHashStore.loadForThreatDetection(context.filesDir)
        val cache = ScanHashCache(context)
        val yaraRulesFingerprint = YaraNativeEngine.ruleSetFingerprint(context)
        val yaraEngineVersion = YaraNativeEngine.CACHE_ENGINE_VERSION
        val knownHashFingerprint = MessageDigest.getInstance("SHA-256").run {
            knownHashes.sorted().forEach { value ->
                val bytes = value.toByteArray(Charsets.UTF_8)
                update(bytes.size.toString().toByteArray(Charsets.UTF_8))
                update(0.toByte())
                update(bytes)
                update(0.toByte())
            }
            digest().joinToString("") { "%02x".format(it.toInt() and 0xff) }
        }
        val visitedDirectories = HashSet<String>()
        var quickExcludedDirectoryCount = 0
        val quickExcludedDirectoryExamples = linkedSetOf<String>()
        val findings = mutableListOf<String>()
        val coverageDiagnostics = mutableListOf<String>()
        var coverageDiagnosticsOmitted = 0

        val filesSeen = AtomicInteger(0)
        val filesSha256Verified = AtomicInteger(0)
        val installedApkSha256Verified = AtomicInteger(0)
        val appsProcessed = AtomicInteger(0)
        val apkPathsDiscoveredProgress = AtomicInteger(0)
        val apkPathsProcessed = AtomicInteger(0)
        val yaraFilesScanned = AtomicInteger(0)
        val yaraCacheHits = AtomicInteger(0)
        val yaraFilesInProgress = AtomicInteger(0)
        val yaraArchiveEntriesScanned = AtomicInteger(0)
        val yaraBytesProcessed = AtomicLong(0L)
        val yaraCachedArchiveEntriesRepresented = AtomicInteger(0)
        val yaraCachedContentBytesRepresented = AtomicLong(0L)
        var filesHashed = 0
        var filesSkippedQuick = 0
        var appsSeen = 0
        var appsHashed = 0
        var cacheHits = 0
        var matches = 0
        var apkThreats = 0
        var apkSuspicious = 0
        var apkReview = 0
        var apkNoKnownThreat = 0
        var apkUnverified = 0
        var preinstalledSystemApks = 0
        var systemApksSkippedQuick = 0
        var storeInstalledAppsSkipped = 0
        var preinstalledSystemApksHashed = 0
        var storeInstalledAppsHashed = 0
        var verifiedSamsungUpdatedApksHashed = 0
        var review = 0
        var yaraRuleMatches = 0
        var yaraScanErrors = 0
        var yaraCoverageIncompleteCount = 0
        val confirmedThreats = mutableListOf<ConfirmedThreatFile>()
        var readErrors = 0
        val contentBytesRead = AtomicLong(0L)
        var discoveredBytes = 0L
        var lastProgressAt = 0L
        var speedSampleAt = startedAt
        var speedSampleBytes = 0L
        var speedSampleFiles = 0
        var currentBytesPerSecond = 0L
        var currentFilesPerSecond = 0L
        val cpuCores = Runtime.getRuntime().availableProcessors().coerceAtLeast(1)
        var cpuSampleAt = startedAt
        var cpuSampleTimeMs = Process.getElapsedCpuTime()
        var currentCpuPercentTotal = 0
        var currentCpuPercentOneCore = 0
        var currentMemoryPssMb = 0
        var currentMemoryPercentRam = 0
        val memorySnapshot = ActivityManager.MemoryInfo()
        val activityManager = context.getSystemService(Context.ACTIVITY_SERVICE) as ActivityManager
        runCatching { activityManager.getMemoryInfo(memorySnapshot) }
        val totalRamBytes = memorySnapshot.totalMem.coerceAtLeast(1L)
        val availableRamBytes = memorySnapshot.availMem.coerceAtLeast(1L)
        val lowResourceDevice = ScanTuning.isLowResourceDevice(
            totalRamBytes = totalRamBytes,
            lowRamDevice = activityManager.isLowRamDevice
        )
        val powerManager = context.getSystemService(Context.POWER_SERVICE) as? android.os.PowerManager
        val thermalStatus = if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.Q) {
            runCatching { powerManager?.currentThermalStatus ?: 0 }.getOrDefault(0)
        } else 0
        val powerSaveMode = runCatching { powerManager?.isPowerSaveMode == true }.getOrDefault(false)
        // Use all cores supported by current free memory; react to Android's
        // low-memory and thermal signals rather than imposing a fixed core cap.
        val initialWorkerCount = ScanTuning.workerCount(
            availableCores = cpuCores,
            totalRamBytes = totalRamBytes,
            availableRamBytes = availableRamBytes,
            lowMemory = memorySnapshot.lowMemory,
            thermalStatus = thermalStatus,
            powerSaveMode = powerSaveMode,
            lowRamDevice = lowResourceDevice
        )
        // Dynamically devote a substantial share of currently available RAM to
        // reusable buffers, divided across active workers. The OS retains priority.
        val totalRamBudget = totalRamBytes * ScanTuning.MEMORY_BUDGET_PERCENT / 100L
        val availableRamBudget = availableRamBytes * 2L / 3L
        val scanMemoryBudgetBytes = minOf(totalRamBudget, availableRamBudget)
        val activeWorkerCount = AtomicInteger(initialWorkerCount)
        val hashBufferSizeBytes = ScanTuning.hashBufferSizeBytes(
            scanMemoryBudgetBytes, initialWorkerCount, lowResourceDevice
        )
        val hashBufferMb = hashBufferSizeBytes / (1024 * 1024)
        // Allocate each large buffer once per worker thread and reuse it for all files.
        val hashWorkerResources = ThreadLocal.withInitial {
            HashWorkerResources(
                MessageDigest.getInstance("SHA-256"),
                ByteArray(hashBufferSizeBytes)
            )
        }
        val hashThreadFactory = java.util.concurrent.ThreadFactory { task ->
            Thread({
                if (lowResourceDevice) {
                    // Keep long-running hashing/YARA work below the UI and interactive app threads.
                    runCatching { Process.setThreadPriority(Process.THREAD_PRIORITY_BACKGROUND) }
                }
                task.run()
            }, if (lowResourceDevice) "Ceri-LowRam-Scan" else "Ceri-Scan")
        }
        val hashExecutor = ThreadPoolExecutor(
            initialWorkerCount, initialWorkerCount, 30L, TimeUnit.SECONDS,
            LinkedBlockingQueue(), hashThreadFactory
        )
        val progressLock = Any()
        var lastTuningAt = startedAt
        var cancelled = false
        var storageInventoryComplete = false
        var directoryTraversalIncomplete = false
        var directoryAccessErrors = 0
        var accessDeniedErrors = 0
        var ioReadErrors = 0
        var changedFileErrors = 0
        var otherReadErrors = 0
        var installedApkPathsDiscovered = 0
        var installedApkSourceErrors = 0
        var installedApkSplitEnumerationErrors = 0

        fun elapsed(): Long = (SystemClock.elapsedRealtime() - startedAt).coerceAtLeast(0L)
        fun addFinding(value: String) {
            if (findings.size < MAX_FINDINGS) findings.add(value)
        }
        fun addCoverageDiagnostic(value: String) {
            if (value.isBlank() || coverageDiagnostics.contains(value)) return
            if (coverageDiagnostics.size < DEVICE_SCAN_MAX_COVERAGE_DIAGNOSTICS) {
                coverageDiagnostics.add(value)
            } else {
                coverageDiagnosticsOmitted++
            }
        }
        fun recordReadError(error: Throwable? = null, fileChanged: Boolean = false) {
            readErrors++
            if (fileChanged) {
                changedFileErrors++
                return
            }
            var cause = error
            while (cause?.cause != null && cause.cause !== cause) cause = cause.cause
            when (cause) {
                is SecurityException -> accessDeniedErrors++
                is ErrnoException -> when (cause.errno) {
                    OsConstants.EACCES, OsConstants.EPERM -> accessDeniedErrors++
                    OsConstants.EIO -> ioReadErrors++
                    OsConstants.ENOENT, OsConstants.ENOTDIR -> changedFileErrors++
                    else -> otherReadErrors++
                }
                is IOException -> ioReadErrors++
                else -> otherReadErrors++
            }
        }
        fun isTransientMissingEntryError(error: Throwable?): Boolean {
            var cause = error
            while (cause?.cause != null && cause.cause !== cause) cause = cause.cause
            return cause is ErrnoException &&
                (cause.errno == OsConstants.ENOENT || cause.errno == OsConstants.ENOTDIR)
        }
        fun recordYaraResult(file: File, result: YaraScanResult, containerHash: String? = null, installedPackageName: String? = null) {
            if (result.coverageIncomplete) yaraCoverageIncompleteCount++
            if (containerHash != null) result.knownHashMatches.forEach { embedded ->
                matches++
                if (confirmedThreats.none { it.absolutePath == file.absolutePath && it.matchedSha256 == embedded.sha256 }) {
                    confirmedThreats += ConfirmedThreatFile(
                        absolutePath = file.absolutePath,
                        fileName = file.name,
                        sha256 = containerHash,
                        sizeBytes = file.length(),
                        installedPackageName = installedPackageName,
                        matchedSha256 = embedded.sha256,
                        matchedEntryName = embedded.entryName
                    )
                }
                addFinding("TEHDİT TESPİT EDİLDİ: ${file.name}!/${embedded.entryName} — arşiv içeriği SHA-256 bilinen zararlı göstergeyle eşleşti.")
            }
            result.skippedReason?.let { reason ->
                ScanFindingPolicy.coverageReasonForReport(reason)?.let { coverageReason ->
                    val detail = "YARA-X KAPSAM NOTU: ${file.name} (${file.absolutePath.take(240)}) — $coverageReason"
                    addCoverageDiagnostic(detail)
                    addFinding(detail)
                }
            }
            result.error?.takeIf { it.isNotBlank() }?.let { error ->
                yaraScanErrors++
                val detail = "YARA-X TARAMA HATASI: ${file.name} (${file.absolutePath.take(240)}) | Hata: " +
                    error.take(240) + ". Bu dosya için YARA sonucu doğrulanamadı."
                addCoverageDiagnostic(detail)
                addFinding(detail)
            }
            yaraRuleMatches += result.matches.count { !it.severity.equals("test", ignoreCase = true) }
            result.matches.filter { ScanFindingPolicy.shouldShowYaraMatch(it.severity) }.forEach { match ->
                addFinding("YARA-X ÖNCELİKLİ İNCELEME: " + file.name.take(120) + " | Kural: " + match.ruleName +
                    " | Seviye: " + match.severity + (match.sourceName?.let { " | İçerik: " + it } ?: "") +
                    ". Bu yüksek öncelikli inceleme sinyalidir; tek başına doğrulanmış zararlı yazılım hükmü değildir.")
            }
        }
        fun countDiscovered(size: Long) {
            if (size > 0L) discoveredBytes = safeAdd(discoveredBytes, size)
        }
        fun publish(force: Boolean = false) {
            synchronized(progressLock) {
                val now = SystemClock.elapsedRealtime()
                if (!force && now - lastProgressAt < PROGRESS_INTERVAL_MS) return
                lastProgressAt = now
                val spent = elapsed()
                if (now - lastTuningAt >= 3_000L) {
                    val liveMemory = ActivityManager.MemoryInfo()
                    runCatching { activityManager.getMemoryInfo(liveMemory) }
                    val liveThermal = if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.Q) {
                        runCatching { powerManager?.currentThermalStatus ?: 0 }.getOrDefault(0)
                    } else 0
                    val livePowerSave = runCatching { powerManager?.isPowerSaveMode == true }.getOrDefault(false)
                    val tunedWorkers = ScanTuning.workerCount(
                        availableCores = cpuCores,
                        totalRamBytes = liveMemory.totalMem.takeIf { it > 0L } ?: totalRamBytes,
                        availableRamBytes = liveMemory.availMem.coerceAtLeast(0L),
                        lowMemory = liveMemory.lowMemory,
                        thermalStatus = liveThermal,
                        powerSaveMode = livePowerSave,
                        lowRamDevice = lowResourceDevice
                    )
                    val previousWorkers = activeWorkerCount.get()
                    if (tunedWorkers > previousWorkers) {
                        hashExecutor.maximumPoolSize = tunedWorkers
                        hashExecutor.corePoolSize = tunedWorkers
                    } else if (tunedWorkers < previousWorkers) {
                        hashExecutor.corePoolSize = tunedWorkers
                        hashExecutor.maximumPoolSize = tunedWorkers
                    }
                    activeWorkerCount.set(tunedWorkers)
                    lastTuningAt = now
                }
                val sampleElapsed = now - speedSampleAt
                if (sampleElapsed >= 1_000L) {
                    val sampleBytes = (contentBytesRead.get() - speedSampleBytes).coerceAtLeast(0L)
                    currentBytesPerSecond = sampleBytes * 1000L / sampleElapsed
                    currentFilesPerSecond = ((filesSeen.get() - speedSampleFiles).coerceAtLeast(0) * 1000L) / sampleElapsed
                    speedSampleAt = now
                    speedSampleBytes = contentBytesRead.get()
                    speedSampleFiles = filesSeen.get()
                }
                val cpuElapsed = now - cpuSampleAt
                if (cpuElapsed >= 1_000L) {
                    val processCpuNow = Process.getElapsedCpuTime()
                    val processCpuDelta = (processCpuNow - cpuSampleTimeMs).coerceAtLeast(0L)
                    currentCpuPercentOneCore = ((processCpuDelta * 100L) / cpuElapsed).coerceAtMost(100L * cpuCores).toInt()
                    currentCpuPercentTotal = (currentCpuPercentOneCore / cpuCores).coerceIn(0, 100)
                    cpuSampleAt = now
                    cpuSampleTimeMs = processCpuNow
                    currentMemoryPssMb = (Debug.getPss().coerceAtLeast(0L) / 1024L).coerceAtMost(Int.MAX_VALUE.toLong()).toInt()
                    currentMemoryPercentRam = ((currentMemoryPssMb.toLong() * 1024L * 1024L * 100L) / totalRamBytes).toInt().coerceIn(0, 100)
                }
                onProgress(
                    DeviceScanProgress(
                        stage = DeviceScanStage.SCANNING,
                        filesDone = filesSeen.get(),
                        totalFiles = 0,
                        bytesDone = contentBytesRead.get(),
                        totalBytes = discoveredBytes,
                        percent = null,
                        bytesPerSecond = currentBytesPerSecond,
                        filesPerSecond = currentFilesPerSecond,
                        cpuPercentTotal = currentCpuPercentTotal,
                        cpuPercentOneCore = currentCpuPercentOneCore,
                        memoryPssMb = currentMemoryPssMb,
                        memoryPercentRam = currentMemoryPercentRam,
                        cpuCores = cpuCores,
                        etaMillis = null,
                        elapsedMillis = spent,
                        appsDone = appsProcessed.get(),
                        appsTotal = appsSeen,
                        workerCount = activeWorkerCount.get(),
                        hashBufferMb = hashBufferMb,
                        memoryBudgetPercent = ScanTuning.MEMORY_BUDGET_PERCENT,
                        apkPathsDiscovered = apkPathsDiscoveredProgress.get(),
                        apkPathsProcessed = apkPathsProcessed.get(),
                        apkPathsSha256Verified = installedApkSha256Verified.get(),
                        filesSha256Verified = filesSha256Verified.get(),
                        yaraFilesScanned = yaraFilesScanned.get(),
                        yaraCacheHits = yaraCacheHits.get(),
                        yaraFilesInProgress = yaraFilesInProgress.get(),
                        yaraArchiveEntriesScanned = yaraArchiveEntriesScanned.get(),
                        yaraBytesProcessed = yaraBytesProcessed.get(),
                        yaraCachedArchiveEntriesRepresented = yaraCachedArchiveEntriesRepresented.get(),
                        yaraCachedContentBytesRepresented = yaraCachedContentBytesRepresented.get()
                    )
                )
            }
        }
        // Path hashing stays on the inventory thread; every worker owns its own digest.
        val pathDigest = MessageDigest.getInstance("SHA-256")

        fun cacheKey(path: String): String {
            pathDigest.reset()
            return toHex(pathDigest.digest(path.toByteArray(Charsets.UTF_8)))
        }
        fun fileFingerprint(stat: StructStat): String {
            // Reuse the stat already obtained while enumerating the directory.
            val modifiedMillis = if (Build.VERSION.SDK_INT >= 27) {
                stat.st_mtim.tv_sec * 1000L + stat.st_mtim.tv_nsec / 1_000_000L
            } else {
                stat.st_mtime * 1000L
            }
            // Include filesystem identity and allocation metadata as additional change signals.
            // Android 8 exposes second-resolution timestamps; the 24-hour full re-hash
            // policy limits how long an unchanged metadata fingerprint can be trusted.
            return "${stat.st_dev}|${stat.st_ino}|${stat.st_mode}|${stat.st_nlink}|" +
                "${stat.st_uid}|${stat.st_gid}|${stat.st_rdev}|${stat.st_size}|" +
                "$modifiedMillis|${stat.st_ctime}|${stat.st_blocks}"
        }
        // Tek tamponu tarama boyunca yeniden kullan: her dosyada bellek ayırma
        // ve ikinci BufferedInputStream tamponu oluşturma maliyetini önler.
        fun readHeader(file: File): ByteArray {
            val header = ByteArray(HEADER_BUFFER_SIZE)
            FileInputStream(file).use { input ->
                var offset = 0
                while (offset < header.size) {
                    val count = input.read(header, offset, header.size - offset)
                    if (count < 0) break
                    if (count == 0) continue
                    offset += count
                }
                contentBytesRead.addAndGet(offset.toLong())
                publish()
            }
            return header
        }


        fun scanYara(
            file: File,
            sha256: String,
            pathKey: String,
            fingerprint: String,
            installedPackageName: String?
        ): YaraWorkOutcome {
            if (!YaraNativeEngine.isCandidate(file)) {
                return YaraWorkOutcome(YaraScanResult(emptyList()))
            }
            val packageContext = YaraNativeEngine.cachePolicyContext(
                installedPackageName,
                lowResourceQuickMode = lowResourceDevice && mode == DeviceScanMode.QUICK
            )
            val cachedRaw = if (yaraRulesFingerprint != null) {
                cache.getYaraResult(
                    pathKey = pathKey,
                    fingerprint = fingerprint,
                    sha256 = sha256,
                    rulesFingerprint = yaraRulesFingerprint,
                    engineVersion = yaraEngineVersion,
                    knownHashFingerprint = knownHashFingerprint,
                    packageContext = packageContext
                )
            } else null

            if (cachedRaw != null) {
                yaraCacheHits.incrementAndGet()
                yaraCachedArchiveEntriesRepresented.addAndGet(cachedRaw.archiveEntriesScanned.coerceAtLeast(0))
                yaraCachedContentBytesRepresented.addAndGet(cachedRaw.contentBytesProcessed.coerceAtLeast(0L))
                return YaraWorkOutcome(
                    result = YaraNativeEngine.scanFile(
                        context, file, sha256,
                        lowResourceMode = lowResourceDevice,
                        quickMode = mode == DeviceScanMode.QUICK,
                        installedPackageName = installedPackageName,
                        knownHashes = knownHashes,
                        cachedRawResult = cachedRaw
                    ),
                    cacheHit = true
                ).also { publish() }
            }

            yaraFilesInProgress.incrementAndGet()
            publish(force = true)
            var rawCachePayload: YaraScanResult? = null
            var previousEntries = 0
            var previousBytes = 0L
            val result = try {
                YaraNativeEngine.scanFile(
                    context, file, sha256,
                    lowResourceMode = lowResourceDevice,
                    quickMode = mode == DeviceScanMode.QUICK,
                    installedPackageName = installedPackageName,
                    knownHashes = knownHashes,
                    onRawResult = { rawCachePayload = it },
                    onProgress = { yaraProgress ->
                        val entryDelta = (yaraProgress.scannedEntries - previousEntries).coerceAtLeast(0)
                        val byteDelta = (yaraProgress.processedBytes - previousBytes).coerceAtLeast(0L)
                        if (entryDelta > 0) yaraArchiveEntriesScanned.addAndGet(entryDelta)
                        if (byteDelta > 0L) yaraBytesProcessed.addAndGet(byteDelta)
                        previousEntries = yaraProgress.scannedEntries
                        previousBytes = yaraProgress.processedBytes
                        publish()
                    }
                )
            } finally {
                yaraFilesInProgress.decrementAndGet()
                yaraFilesScanned.incrementAndGet()
                publish(force = true)
            }
            // Progress callbacks can be sparse for skipped-only archive members. Reconcile
            // against the final raw result so the completed scan still reports exact totals.
            val unreportedEntries = (result.archiveEntriesScanned - previousEntries).coerceAtLeast(0)
            val unreportedBytes = (result.contentBytesProcessed - previousBytes).coerceAtLeast(0L)
            if (unreportedEntries > 0) yaraArchiveEntriesScanned.addAndGet(unreportedEntries)
            if (unreportedBytes > 0L) yaraBytesProcessed.addAndGet(unreportedBytes)
            publish(force = true)
            return YaraWorkOutcome(result, rawCachePayload, false)
        }

        fun persistYaraCache(
            sha256: String,
            pathKey: String,
            fingerprint: String,
            installedPackageName: String?,
            outcome: YaraWorkOutcome
        ) {
            val raw = outcome.rawCachePayload ?: return
            val rulesFingerprint = yaraRulesFingerprint ?: return
            if (outcome.cacheHit) return
            cache.putYaraResult(
                pathKey = pathKey,
                fingerprint = fingerprint,
                sha256 = sha256,
                rulesFingerprint = rulesFingerprint,
                engineVersion = yaraEngineVersion,
                knownHashFingerprint = knownHashFingerprint,
                packageContext = YaraNativeEngine.cachePolicyContext(
                    installedPackageName,
                    lowResourceQuickMode = lowResourceDevice && mode == DeviceScanMode.QUICK
                ),
                result = raw
            )
        }

        fun fullHash(
            file: File,
            pathKey: String,
            beforeFingerprint: String,
            installedPackageName: String? = null
        ): HashOutcome {
            // Digest and the device-profile-sized buffer are private to this worker and reused for each file.
            val resources = hashWorkerResources.get()
            val contentDigest = resources.digest.apply { reset() }
            val hashBuffer = resources.buffer
            val prefix = resources.prefix
            var countRead = 0L
            var complete = false
            var prefixCount = 0
            FileInputStream(file).use { input ->
                while (true) {
                    if (isCancelled()) break
                    val count = input.read(hashBuffer)
                    if (count < 0) {
                        complete = true
                        break
                    }
                    if (count == 0) continue
                    if (prefixCount < prefix.size) {
                        val copied = minOf(prefix.size - prefixCount, count)
                        System.arraycopy(hashBuffer, 0, prefix, prefixCount, copied)
                        prefixCount += copied
                    }
                    contentDigest.update(hashBuffer, 0, count)
                    countRead = safeAdd(countRead, count.toLong())
                    contentBytesRead.addAndGet(count.toLong())
                    publish()
                }
            }
            val hash = if (complete) toHex(contentDigest.digest()) else null
            val yaraOutcome = if (complete) {
                scanYara(file, hash!!, pathKey, beforeFingerprint, installedPackageName)
            } else null
            return HashOutcome(
                hash,
                complete,
                countRead,
                complete && isExecutableHeader(prefix, prefixCount),
                yaraOutcome?.result ?: YaraScanResult(emptyList()),
                yaraOutcome?.rawCachePayload,
                yaraOutcome?.cacheHit ?: false
            )
        }
        fun recordVerdict(
            file: File,
            hash: String,
            isApk: Boolean,
            preinstalledSystemApk: Boolean,
            skipCapabilityAnalysis: Boolean,
            installedPackageName: String? = null
        ) {
            if (KnownThreatHashPolicy.matches(hash, knownHashes)) {
                matches++
                if (isApk) apkThreats++
                val target = if (preinstalledSystemApk) "önceden yüklenmiş sistem APK'sı" else file.name.take(160)
                addFinding("TEHDİT TESPİT EDİLDİ: $target — SHA-256 bilinen zararlı göstergeyle eşleşti.")
                if (confirmedThreats.none { it.absolutePath == file.absolutePath && it.sha256 == hash }) {
                    confirmedThreats += ConfirmedThreatFile(file.absolutePath, file.name, hash, file.length(), installedPackageName)
                }
                return
            }
            if (!isApk || skipCapabilityAnalysis) return
            val assessment = ApkThreatAnalyzer.assess(context, file, hash, knownHashes)
            when (assessment.verdict) {
                ApkVerdict.KNOWN_THREAT -> {
                    apkThreats++
                    addFinding("TEHDİT TESPİT EDİLDİ: ${file.name.take(160)} — bilinen tehdit imzası.")
                }
                ApkVerdict.SUSPICIOUS -> {
                    apkSuspicious++
                    val packageLabel = assessment.packageName ?: "bilinmiyor"
                    val riskDetails = assessment.riskReasons.joinToString("; ")
                    addFinding("YÜKSEK RİSK SİNYALİ APK: ${file.name.take(160)} | Paket: $packageLabel | Risk puanı: ${assessment.riskScore} | $riskDetails. Bu bulgu kesin virüs kanıtı değildir; güçlü risk birleşimi nedeniyle öncelikli inceleme gerekir.")
                }
                ApkVerdict.REVIEW -> {
                    // Keep low-confidence review counts internally; do not label ordinary APKs as suspicious.
                    apkReview++
                }
                ApkVerdict.NO_KNOWN_THREAT -> {
                    // A negative/ordinary assessment is not a user-facing finding.
                    apkNoKnownThreat++
                }
                ApkVerdict.UNVERIFIED -> {
                    apkUnverified++
                    addFinding("APK DOĞRULANAMADI: ${file.name.take(160)} — paket içeriği okunamadı; zararlı olduğu sonucuna varılmadı.")
                }
            }
        }

        data class PendingHash(
            val file: File,
            val installedApk: Boolean,
            val extension: String,
            val isApk: Boolean,
            val installedPackageName: String?,
            val preinstalledSystemApk: Boolean,
            val trustedStoreInstalledApp: Boolean,
            val verifiedSamsungUpdatedApp: Boolean,
            val skipCapabilityAnalysis: Boolean,
            val pathKey: String,
            val beforeFingerprint: String,
            val future: Future<HashOutcome>
        )
        val pendingHashes = ArrayDeque<PendingHash>()

        fun processHashResult(pending: PendingHash) {
            try {
                val outcome = pending.future.get()
                if (!outcome.complete) {
                    if (isCancelled()) cancelled = true else {
                        recordReadError()
                    }
                    return
                }
                val hash = outcome.hash ?: return
                val afterStat = try {
                    Os.stat(pending.file.absolutePath)
                } catch (error: Exception) {
                    recordReadError(error)
                    addFinding("APK/DOSYA METADATA DOĞRULANAMADI: ${pending.file.name.take(120)} — hash sonrası dosya metadata bilgisi okunamadı.")
                    return
                }
                val afterFingerprint = fileFingerprint(afterStat)
                if (pending.beforeFingerprint != afterFingerprint) {
                    recordReadError(fileChanged = true)
                    addFinding("DOSYA DEĞİŞTİ: ${pending.file.name.take(120)} — tarama sırasında değiştiği için güvenilir hüküm verilmedi.")
                    return
                }
                cache.put(pending.pathKey, afterFingerprint, hash)
                persistYaraCache(
                    hash, pending.pathKey, afterFingerprint, pending.installedPackageName,
                    YaraWorkOutcome(outcome.yaraResult, outcome.yaraCachePayload, outcome.yaraCacheHit)
                )
                if (outcome.executableHeader && pending.extension !in setOf(
                        ".apk", ".apks", ".xapk", ".dex", ".jar", ".so", ".exe", ".sh", ".bat", ".ps1"
                    )
                ) {
                    review++
                    addFinding("İÇERİK-UZANTI UYUŞMAZLIĞI: ${pending.file.name.take(160)} — dosya adı çalıştırılabilir içerikle uyuşmuyor; inceleme önerilir.")
                }
                recordYaraResult(pending.file, outcome.yaraResult, hash, pending.installedPackageName)
                if (pending.installedApk) {
                    appsHashed++
                    installedApkSha256Verified.incrementAndGet()
                    if (pending.preinstalledSystemApk) preinstalledSystemApksHashed++
                    if (pending.trustedStoreInstalledApp) storeInstalledAppsHashed++
                    if (pending.verifiedSamsungUpdatedApp) verifiedSamsungUpdatedApksHashed++
                } else {
                    filesHashed++
                    filesSha256Verified.incrementAndGet()
                }
                recordVerdict(
                    pending.file, hash, pending.isApk,
                    pending.preinstalledSystemApk, pending.skipCapabilityAnalysis,
                    pending.installedPackageName
                )
            } catch (error: SecurityException) {
                recordReadError(error)
                addCoverageDiagnostic("DOSYA ERİŞİM HATASI: ${pending.file.absolutePath} | SecurityException: ${error.message ?: "neden belirtilmedi"}")
                addFinding("ERİŞİM HATASI: ${pending.file.name.take(120)} okunamadı (SecurityException).")
            } catch (error: Exception) {
                if (isCancelled()) cancelled = true else {
                    recordReadError(error)
                    addCoverageDiagnostic("DOSYA OKUMA HATASI: ${pending.file.absolutePath} | ${error.javaClass.simpleName}: ${error.message ?: "ayrıntı yok"}")
                    addFinding("OKUMA HATASI: ${pending.file.name.take(120)} (${error.javaClass.simpleName}).")
                }
            }
        }

        fun drainPendingHashes(force: Boolean = false) {
            while (pendingHashes.isNotEmpty() && (force || pendingHashes.size >= activeWorkerCount.get())) {
                processHashResult(pendingHashes.removeFirst())
            }
        }

        fun inspectFile(
            file: File,
            installedApk: Boolean,
            initialStat: StructStat,
            preinstalledSystemApk: Boolean = false,
            trustedStoreInstalledApp: Boolean = false,
            verifiedSamsungUpdatedApp: Boolean = false,
            skipCapabilityAnalysis: Boolean = false,
            installedPackageName: String? = null
        ) {
            if (isCancelled()) { cancelled = true; return }
            // Caller checked the entry type; FileInputStream reports access errors without duplicate metadata calls.
            countDiscovered(initialStat.st_size)
            // Factory-installed and trusted-store APKs still receive SHA-256 + YARA-X
            // checks in QUICK mode. Their package permission/capability analysis remains
            // excluded by InstalledApkScanPolicy to avoid noisy system-app findings.
            val ext = file.extension.lowercase(Locale.ROOT).let { if (it.isEmpty()) "" else ".$it" }
            val isApk = ext == ".apk"
            if (ext in reviewExtensions) review++

            // In quick mode, decide by file type/header before touching the SQL cache.
            if (!ScanPolicy.shouldHash(mode, ext)) {
                val header = try {
                    readHeader(file)
                } catch (error: Exception) {
                    recordReadError(error)
                    return
                }
                if (!ScanPolicy.requiresFullHashFromHeader(header)) {
                    filesSkippedQuick++
                    return
                }
            }

            val pathKey = cacheKey(file.path)
            val beforeFingerprint = fileFingerprint(initialStat)
            // Reuse only a recent complete hash for the exact path and metadata fingerprint.
            // Expired, migrated, or metadata-changed records fall through to a complete re-hash.
            val cachedHash = cache.get(pathKey, beforeFingerprint)
            val oldHash = cachedHash
                ?.takeIf {
                    ScanPolicy.isHashCacheEntryFresh(
                        it.verifiedAtMillis,
                        System.currentTimeMillis()
                    )
                }
                ?.sha256
            if (oldHash != null) {
                val cachedYaraOutcome = if (YaraNativeEngine.isCandidate(file)) {
                    scanYara(file, oldHash, pathKey, beforeFingerprint, installedPackageName)
                } else null
                val afterStat = try {
                    Os.stat(file.absolutePath)
                } catch (error: Exception) {
                    recordReadError(error)
                    addFinding("DOSYA METADATA DOĞRULANAMADI: ${file.name.take(120)} — önbellek kontrolü sırasında metadata okunamadı.")
                    return
                }
                val afterFingerprint = fileFingerprint(afterStat)
                if (beforeFingerprint != afterFingerprint) {
                    recordReadError(fileChanged = true)
                    addFinding("DOSYA DEĞİŞTİ: ${file.name.take(120)} — önbellek doğrulamasından sonra değiştiği için güvenilir hüküm verilmedi.")
                    return
                }
                cachedYaraOutcome?.let {
                    persistYaraCache(oldHash, pathKey, afterFingerprint, installedPackageName, it)
                }
                cacheHits++
                if (installedApk) {
                    appsHashed++
                    installedApkSha256Verified.incrementAndGet()
                    if (preinstalledSystemApk) preinstalledSystemApksHashed++
                    if (trustedStoreInstalledApp) storeInstalledAppsHashed++
                    if (verifiedSamsungUpdatedApp) verifiedSamsungUpdatedApksHashed++
                } else {
                    filesHashed++
                    filesSha256Verified.incrementAndGet()
                }
                cachedYaraOutcome?.let { recordYaraResult(file, it.result, oldHash, installedPackageName) }
                recordVerdict(file, oldHash, isApk, preinstalledSystemApk, skipCapabilityAnalysis, installedPackageName)
                return
            }

            try {
                val future = hashExecutor.submit<HashOutcome> {
                    fullHash(file, pathKey, beforeFingerprint, installedPackageName)
                }
                pendingHashes.addLast(
                    PendingHash(
                        file, installedApk, ext, isApk, installedPackageName, preinstalledSystemApk,
                        trustedStoreInstalledApp, verifiedSamsungUpdatedApp, skipCapabilityAnalysis,
                        pathKey, beforeFingerprint, future
                    )
                )
                // Keep no more than the selected worker count in flight; waiting on the
                // oldest item applies back-pressure and avoids an unbounded file queue.
                drainPendingHashes()
            } catch (error: Exception) {
                recordReadError(error)
            }
        }

        // Aşama 1: Android'e görünür kurulu uygulamaların APK kaynakları.
        val applications = try {
            context.packageManager.getInstalledApplications(PackageManager.GET_META_DATA)
        } catch (e: Exception) {
            recordReadError(e)
            addFinding("Yüklü uygulama listesi okunamadı: ${e.javaClass.simpleName}")
            emptyList()
        }
        appsSeen = applications.size
        for (app in applications) {
            if (isCancelled()) { cancelled = true; break }
            val apkPaths = ArrayList<String>()
            var baseApkPathError: Exception? = null
            val baseApkPath = try {
                app.sourceDir?.takeIf { it.isNotBlank() }
            } catch (error: Exception) {
                baseApkPathError = error
                null
            }
            if (baseApkPath != null) {
                apkPaths.add(baseApkPath)
            } else {
                installedApkSourceErrors++
                recordReadError(baseApkPathError)
                addCoverageDiagnostic("APK ANA KAYNAĞI EKSİK: ${app.packageName} — kurulu paketin ana APK yolu doğrulanamadı.")
                addFinding("APK ANA KAYNAĞI EKSİK: ${app.packageName} — kurulu paketin ana APK yolu doğrulanamadı.")
            }
            try {
                app.splitSourceDirs?.filter { it.isNotBlank() }?.forEach { apkPaths.add(it) }
            } catch (error: Exception) {
                installedApkSplitEnumerationErrors++
                recordReadError(error)
                addCoverageDiagnostic("APK SPLIT LİSTESİ OKUNAMADI: ${app.packageName} | ${error.javaClass.simpleName}: ${error.message ?: "ayrıntı yok"}")
                addFinding("APK SPLIT LİSTESİ OKUNAMADI: ${app.packageName} — ek APK kaynaklarının kapsamı doğrulanamadı.")
            }
            installedApkPathsDiscovered += apkPaths.distinct().size
            apkPathsDiscoveredProgress.set(installedApkPathsDiscovered)
            publish()
            val preinstalledSystemApp = AppPackageOriginPolicy.isPreinstalledSystemApp(app.flags)
            if (preinstalledSystemApp) {
                preinstalledSystemApks += apkPaths.size
            }
            val installer = AppPackageOriginPolicy.installSource(
                context.packageManager, app.packageName
            )
            val trustedStoreInstalledApp = AppPackageOriginPolicy.isTrustedStoreInstaller(installer)
            val verifiedSamsungUpdatedApp = AppPackageOriginPolicy.isTrustedSamsungUpdate(
                context.packageManager, app.packageName, installer
            )
            val scanAction = InstalledApkScanPolicy.action(
                mode = mode,
                preinstalledSystemApp = preinstalledSystemApp,
                trustedStoreInstaller = trustedStoreInstalledApp,
                verifiedSamsungUpdate = verifiedSamsungUpdatedApp
            )
            if (scanAction == InstalledApkScanAction.SKIP) {
                if (preinstalledSystemApp) systemApksSkippedQuick++
                if (trustedStoreInstalledApp) storeInstalledAppsSkipped++
                appsProcessed.incrementAndGet()
                publish()
                continue
            }
            for (path in apkPaths.distinct()) {
                if (isCancelled()) { cancelled = true; break }
                val apk = File(path)
                var apkStatError: Exception? = null
                val apkStat = try {
                    Os.stat(apk.absolutePath)
                } catch (error: Exception) {
                    apkStatError = error
                    null
                }
                if (apkStat == null) {
                    installedApkSourceErrors++
                    recordReadError(apkStatError)
                    addCoverageDiagnostic("APK KAYNAĞI OKUNAMADI: ${apk.absolutePath} | ${apkStatError?.javaClass?.simpleName ?: "bilinmeyen hata"}: ${apkStatError?.message ?: "ayrıntı yok"}")
                    addFinding("APK KAYNAĞI OKUNAMADI: ${apk.name.take(120)} — kurulu APK kaynağına erişilemedi.")
                } else if ((apkStat.st_mode.toInt() and OsConstants.S_IFMT) == OsConstants.S_IFREG) {
                    inspectFile(
                        apk, true, apkStat,
                        preinstalledSystemApk = preinstalledSystemApp,
                        trustedStoreInstalledApp = trustedStoreInstalledApp,
                        verifiedSamsungUpdatedApp = verifiedSamsungUpdatedApp,
                        skipCapabilityAnalysis = !InstalledApkScanPolicy.shouldAnalyzeCapabilities(
                            isBaseApk = path == baseApkPath,
                            action = scanAction
                        ),
                        installedPackageName = app.packageName
                    )
                } else {
                    installedApkSourceErrors++
                    recordReadError()
                    addFinding("APK KAYNAĞI GEÇERSİZ: ${apk.name.take(120)} — normal dosya olarak doğrulanamadı.")
                }
                apkPathsProcessed.incrementAndGet()
                publish()
            }
            if (cancelled) break
            appsProcessed.incrementAndGet()
            publish()
        }

        // Aşama 2: Dahili depolama, SD kart ve bağlı USB depolama kökleri.
        val roots = storageRoots(context)
        if (!cancelled) {
            val directories = ArrayDeque<File>()
            roots.forEach { root ->
                ScanPolicy.priorityFolders(mode).forEach { relative ->
                    val preferred = File(root.directory, relative)
                    if (preferred.isDirectory && preferred.canRead()) {
                        val canonicalPreferred = try { preferred.canonicalFile } catch (_: Exception) { null }
                        if (canonicalPreferred != null && isInsideStorageRoots(canonicalPreferred.path, roots)) {
                            directories.addLast(canonicalPreferred)
                        }
                    }
                }
            }
            roots.forEach { directories.addLast(it.directory) }

            while (directories.isNotEmpty()) {
                if (isCancelled()) { cancelled = true; break }
                val dir = directories.removeFirst()
                // All queued directories are canonicalized at enqueue time.
                val canonical = dir
                if (!isInsideStorageRoots(canonical.path, roots)) {
                    recordReadError()
                    directoryAccessErrors++
                    directoryTraversalIncomplete = true
                    val detail = "KLASÖR DOLAŞIM GÜVENLİK SINIRI: ${canonical.absolutePath} — yol izin verilen depolama köklerinin dışında; takip edilmedi."
                    addCoverageDiagnostic(detail)
                    addFinding(detail)
                    continue
                }
                if (!visitedDirectories.add(canonical.path)) continue
                var directoryListError: Exception? = null
                val children = try {
                    canonical.listFiles()
                } catch (error: Exception) {
                    directoryListError = error
                    null
                }
                if (children == null) {
                    val listingFailure = directoryListError
                        ?: runCatching { Os.stat(canonical.absolutePath) }.exceptionOrNull()
                        ?: if (!canonical.canRead()) {
                            SecurityException("Klasör okunabilir değil.")
                        } else {
                            IOException("listFiles() okunabilir klasör için null döndürdü.")
                        }
                    if (isTransientMissingEntryError(listingFailure)) {
                        recordReadError(listingFailure, fileChanged = true)
                        val detail = "KLASÖR TARAMA SIRASINDA KAYBOLDU: ${canonical.absolutePath} — envanter ilerlerken silinmiş veya taşınmış."
                        addCoverageDiagnostic(detail)
                        addFinding(detail)
                    } else {
                        recordReadError(listingFailure)
                        directoryAccessErrors++
                        directoryTraversalIncomplete = true
                        val detail = "KLASÖR DOLAŞIM HATASI: ${canonical.absolutePath} | ${listingFailure.javaClass.simpleName}: ${listingFailure.message ?: "ayrıntı yok"}"
                        addCoverageDiagnostic(detail)
                        addFinding("ERİŞİM HATASI: klasör listelenemedi: ${canonical.name.take(120)} (${listingFailure.javaClass.simpleName}).")
                    }
                    continue
                }

                // listFiles() sırasını koru; tüm girdileri alfabetik sıralamak
                // büyük klasörlerde ek CPU ve geçici bellek tüketiyordu.
                for (child in children) {
                    if (isCancelled()) { cancelled = true; break }
                    // lstat tells us whether the entry is a symlink and provides size/metadata
                    // in one call. Normal files no longer need canonicalPath + repeated stat calls.
                    val childStat = try {
                        Os.lstat(child.absolutePath)
                    } catch (error: Exception) {
                        if (isTransientMissingEntryError(error)) {
                            recordReadError(error, fileChanged = true)
                            val detail = "GİRDİ TARAMA SIRASINDA KAYBOLDU: ${child.absolutePath} — klasör listelendikten sonra silinmiş veya taşınmış."
                            addCoverageDiagnostic(detail)
                            addFinding(detail)
                        } else {
                            recordReadError(error)
                            directoryAccessErrors++
                            directoryTraversalIncomplete = true
                            val detail = "GİRDİ METADATA HATASI: ${child.absolutePath} | ${error.javaClass.simpleName}: ${error.message ?: "ayrıntı yok"}"
                            addCoverageDiagnostic(detail)
                            addFinding("ERİŞİM HATASI: ${child.name.take(120)} metadata okunamadı (${error.javaClass.simpleName}).")
                        }
                        continue
                    }
                    val childType = childStat.st_mode.toInt() and OsConstants.S_IFMT
                    val isSymlink = childType == OsConstants.S_IFLNK
                    val safeChild: File
                    val effectiveStat: StructStat
                    if (isSymlink) {
                        safeChild = try {
                            child.canonicalFile
                        } catch (error: Exception) {
                            if (isTransientMissingEntryError(error)) {
                                recordReadError(error, fileChanged = true)
                                val detail = "SEMBOLİK BAĞLANTI HEDEFİ TARAMA SIRASINDA KAYBOLDU: ${child.absolutePath} — hedef çözülürken ortadan kalktı."
                                addCoverageDiagnostic(detail)
                                addFinding(detail)
                            } else {
                                recordReadError(error)
                                directoryAccessErrors++
                                directoryTraversalIncomplete = true
                                val detail = "SEMBOLİK BAĞLANTI HEDEFİ ÇÖZÜMLENEMEDİ: ${child.absolutePath} | ${error.javaClass.simpleName}: ${error.message ?: "ayrıntı yok"}"
                                addCoverageDiagnostic(detail)
                                addFinding(detail)
                            }
                            continue
                        }
                        if (!isInsideStorageRoots(safeChild.path, roots)) {
                            recordReadError()
                            directoryAccessErrors++
                            directoryTraversalIncomplete = true
                            val detail = "SEMBOLİK BAĞLANTI HEDEFİ GÜVENLİK NEDENİYLE ATLANDI: ${child.absolutePath} -> ${safeChild.absolutePath} — hedef izin verilen depolama köklerinin dışında; takip edilmedi."
                            addCoverageDiagnostic(detail)
                            addFinding(detail)
                            continue
                        }
                        effectiveStat = try {
                            Os.stat(safeChild.absolutePath)
                        } catch (error: Exception) {
                            if (isTransientMissingEntryError(error)) {
                                recordReadError(error, fileChanged = true)
                                val detail = "SEMBOLİK BAĞLANTI HEDEFİ TARAMA SIRASINDA KAYBOLDU: ${child.absolutePath} -> ${safeChild.absolutePath}"
                                addCoverageDiagnostic(detail)
                                addFinding(detail)
                            } else {
                                recordReadError(error)
                                directoryAccessErrors++
                                directoryTraversalIncomplete = true
                                val detail = "SEMBOLİK BAĞLANTI HEDEFİ METADATA HATASI: ${child.absolutePath} -> ${safeChild.absolutePath} | ${error.javaClass.simpleName}: ${error.message ?: "ayrıntı yok"}"
                                addCoverageDiagnostic(detail)
                                addFinding(detail)
                            }
                            continue
                        }
                    } else {
                        safeChild = child
                        effectiveStat = childStat
                    }
                    if (!isInsideStorageRoots(safeChild.path, roots)) {
                        recordReadError()
                        directoryAccessErrors++
                        directoryTraversalIncomplete = true
                        val detail = "DOSYA/KLASÖR YOLU GÜVENLİK SINIRI NEDENİYLE ATLANDI: ${child.absolutePath} -> ${safeChild.absolutePath} — yol izin verilen depolama köklerinin dışında; takip edilmedi."
                        addCoverageDiagnostic(detail)
                        addFinding(detail)
                        continue
                    }
                    val entryType = effectiveStat.st_mode.toInt() and OsConstants.S_IFMT
                    if (entryType == OsConstants.S_IFDIR) {
                        // Do not apply app-defined exclusions such as Android/data or Android/obb.
                        // Try every Android-visible directory; permission-denied areas mark the scan partial.
                        if (ScanPolicy.shouldDescendInto(mode, safeChild.name)) {
                            directories.addLast(safeChild)
                        } else if (mode == DeviceScanMode.QUICK) {
                            quickExcludedDirectoryCount++
                            if (quickExcludedDirectoryExamples.size < 16) {
                                quickExcludedDirectoryExamples.add(safeChild.absolutePath)
                            }
                        }
                    } else if (entryType == OsConstants.S_IFREG) {
                        filesSeen.incrementAndGet()
                        inspectFile(safeChild, false, effectiveStat)
                        publish()
                    }
                }
                if (cancelled) break
            }
            storageInventoryComplete = roots.isNotEmpty() && directories.isEmpty() &&
                !cancelled && !directoryTraversalIncomplete && quickExcludedDirectoryCount == 0
        }

        drainPendingHashes(force = true)
        hashExecutor.shutdown()
        cancelled = cancelled || isCancelled()
        cache.close()
        publish(force = true)

        return DeviceScanSummary(
            mode = mode,
            filesSeen = filesSeen.get(),
            filesHashed = filesHashed,
            filesSkippedQuick = filesSkippedQuick,
            appsSeen = appsSeen,
            appsHashed = appsHashed,
            cacheHits = cacheHits,
            matches = matches,
            apkThreats = apkThreats,
            apkSuspicious = apkSuspicious,
            apkReview = apkReview,
            apkNoKnownThreat = apkNoKnownThreat,
            apkUnverified = apkUnverified,
            reviewExtensions = review,
            yaraRuleMatches = yaraRuleMatches,
            yaraScanErrors = yaraScanErrors,
            readErrors = readErrors,
            contentBytesRead = contentBytesRead.get(),
            discoveredBytes = discoveredBytes,
            elapsedMillis = elapsed(),
            storageInventoryComplete = storageInventoryComplete,
            storageVolumes = roots.map { it.label },
            cancelled = cancelled,
            findings = findings,
            workerCount = activeWorkerCount.get(),
            hashBufferMb = hashBufferMb,
            memoryBudgetPercent = ScanTuning.MEMORY_BUDGET_PERCENT,
            preinstalledSystemApks = preinstalledSystemApks,
            systemApksSkippedQuick = systemApksSkippedQuick,
            storeInstalledAppsSkipped = storeInstalledAppsSkipped,
            preinstalledSystemApksHashed = preinstalledSystemApksHashed,
            storeInstalledAppsHashed = storeInstalledAppsHashed,
            verifiedSamsungUpdatedApksHashed = verifiedSamsungUpdatedApksHashed,
            lowResourceProfile = lowResourceDevice,
            yaraCoverageIncompleteCount = yaraCoverageIncompleteCount,
            directoryAccessErrors = directoryAccessErrors,
            accessDeniedErrors = accessDeniedErrors,
            ioReadErrors = ioReadErrors,
            changedFileErrors = changedFileErrors,
            otherReadErrors = otherReadErrors,
            quickExcludedDirectoryCount = quickExcludedDirectoryCount,
            quickExcludedDirectoryExamples = quickExcludedDirectoryExamples.toList(),
            installedApkPathsDiscovered = installedApkPathsDiscovered,
            installedApkSourceErrors = installedApkSourceErrors,
            installedApkSplitEnumerationErrors = installedApkSplitEnumerationErrors,
            coverageDiagnostics = coverageDiagnostics.toList(),
            coverageDiagnosticsOmitted = coverageDiagnosticsOmitted,
            confirmedThreats = confirmedThreats.toList(),
            appsProcessed = appsProcessed.get(),
            apkPathsProcessed = apkPathsProcessed.get(),
            yaraFilesScanned = yaraFilesScanned.get(),
            yaraCacheHits = yaraCacheHits.get(),
            yaraArchiveEntriesScanned = yaraArchiveEntriesScanned.get(),
            yaraBytesProcessed = yaraBytesProcessed.get(),
            yaraCachedArchiveEntriesRepresented = yaraCachedArchiveEntriesRepresented.get(),
            yaraCachedContentBytesRepresented = yaraCachedContentBytesRepresented.get()
        )
    }

    private fun isExecutableHeader(bytes: ByteArray, count: Int): Boolean {
        if (count >= 4 &&
            bytes[0] == 0x7f.toByte() && bytes[1] == 'E'.code.toByte() &&
            bytes[2] == 'L'.code.toByte() && bytes[3] == 'F'.code.toByte()
        ) return true
        if (count >= 4 &&
            bytes[0] == 'd'.code.toByte() && bytes[1] == 'e'.code.toByte() &&
            bytes[2] == 'x'.code.toByte() && bytes[3] == 10.toByte()
        ) return true
        if (count >= 2 && bytes[0] == 'M'.code.toByte() && bytes[1] == 'Z'.code.toByte()) return true
        if (count >= 2 && bytes[0] == '#'.code.toByte() && bytes[1] == '!'.code.toByte()) return true
        return false
    }

    private fun toHex(bytes: ByteArray): String {
        val out = CharArray(bytes.size * 2)
        var index = 0
        for (byte in bytes) {
            val value = byte.toInt() and 0xff
            out[index++] = hexChars[value ushr 4]
            out[index++] = hexChars[value and 0x0f]
        }
        return String(out)
    }

    private data class StorageRoot(val directory: File, val label: String)

    private fun storageRoots(context: Context): List<StorageRoot> {
        val roots = LinkedHashMap<String, String>()

        fun addRoot(candidate: File?, label: String) {
            if (candidate == null) return
            try {
                val root = candidate.canonicalFile
                if (root.isDirectory && root.canRead()) {
                    roots.putIfAbsent(root.path, label)
                }
            } catch (_: Exception) {
                // Unmounted or unavailable storage is skipped.
            }
        }

        addRoot(Environment.getExternalStorageDirectory(), "Dahili depolama")

        // Android 11+ exposes mounted shared volumes, including SD cards and USB OTG.
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.R) {
            try {
                val manager = context.getSystemService(StorageManager::class.java)
                manager?.storageVolumes?.forEach { volume ->
                    val state = volume.state
                    if (state == Environment.MEDIA_MOUNTED ||
                        state == Environment.MEDIA_MOUNTED_READ_ONLY
                    ) {
                        val label = if (volume.isPrimary) {
                            "Dahili depolama"
                        } else {
                            "Harici: ${volume.getDescription(context)}"
                        }
                        addRoot(volume.directory, label)
                    }
                }
            } catch (_: Exception) {
                // Keep the getExternalFilesDirs fallback below.
            }
        }

        // Fallback for older Android versions and devices exposing volumes
        // through app-specific external directories only.
        context.getExternalFilesDirs(null).filterNotNull().forEach { appDir ->
            var volumeRoot = appDir
            repeat(4) { volumeRoot = volumeRoot.parentFile ?: volumeRoot }
            addRoot(volumeRoot, "Harici depolama")
        }

        return roots.map { (path, label) -> StorageRoot(File(path), label) }
    }

    private fun isInsideStorageRoots(candidatePath: String, roots: List<StorageRoot>): Boolean {
        // Candidate and root paths are already canonical; avoid resolving them repeatedly.
        return roots.any { root ->
            val rootPath = root.directory.path.trimEnd(File.separatorChar)
            candidatePath == rootPath || candidatePath.startsWith(rootPath + File.separator)
        }
    }

    private fun isBlockedDirectory(path: String): Boolean {
        val normalized = path.replace(File.separatorChar, '/') + "/"
        return normalized.contains("/Android/data/") || normalized.contains("/Android/obb/")
    }

    private fun safeAdd(current: Long, amount: Long): Long =
        if (amount > 0L && current > Long.MAX_VALUE - amount) Long.MAX_VALUE else current + amount
}
