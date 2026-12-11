package com.example.cepkalkan

import android.content.Context
import android.os.Environment
import android.os.SystemClock
import java.io.File
import java.security.MessageDigest
import java.util.ArrayDeque
import java.util.Locale

enum class DeviceScanStage { COUNTING, SCANNING }

data class DeviceScanProgress(
    val stage: DeviceScanStage,
    val filesDone: Int,
    val totalFiles: Int,
    val bytesDone: Long,
    val totalBytes: Long,
    val percent: Int?,
    val bytesPerSecond: Long,
    val etaMillis: Long?,
    val elapsedMillis: Long
)

data class DeviceScanSummary(
    val filesSeen: Int,
    val filesHashed: Int,
    val matches: Int,
    val reviewExtensions: Int,
    val skippedLarge: Int,
    val readErrors: Int,
    val bytesRead: Long,
    val totalBytes: Long,
    val elapsedMillis: Long,
    val cancelled: Boolean,
    val timeLimitReached: Boolean,
    val byteLimitReached: Boolean,
    val fileLimitReached: Boolean,
    val findings: List<String>
) {
    val isPartial: Boolean
        get() = cancelled || timeLimitReached || byteLimitReached || fileLimitReached

    fun report(): String = buildString {
        appendLine(if (cancelled) "Hızlı tarama kullanıcı tarafından durduruldu" else if (isPartial) "Hızlı tarama sınırına ulaştı" else "Hızlı tarama tamamlandı")
        appendLine("İncelenen dosya: $filesSeen")
        appendLine("Tam SHA-256 hesaplanan: $filesHashed")
        appendLine("Yerel tehdit listesi eşleşmesi: $matches")
        appendLine("İncelenmesi önerilen uzantı: $reviewExtensions")
        appendLine("Büyük dosya / kalan bütçeye sığmayan: $skippedLarge")
        appendLine("Okuma hatası: $readErrors")
        appendLine("Okunan veri: ${bytesRead / (1024L * 1024L)} MB / 200 MB üst sınır")
        appendLine("Geçen süre: ${elapsedMillis / 1000L} saniye / 110 saniye üst sınır")
        if (timeLimitReached) appendLine("Süre sınırına ulaşıldı.")
        if (byteLimitReached) appendLine("Veri sınırına ulaşıldı.")
        if (fileLimitReached) appendLine("Dosya sayısı sınırına ulaşıldı.")
        if (findings.isNotEmpty()) {
            appendLine()
            appendLine("BULGULAR")
            findings.forEach { appendLine(it) }
        }
        appendLine()
        appendLine("ÖNEMLİ: Bu, iki dakikaya sığan hızlı kontroldür; tüm cihazın veya tüm dosyaların tarandığı anlamına gelmez. Yalnızca Android'in erişim izni verdiği ortak depolama alanını kontrol eder. Uzantı uyarısı tek başına zararlı yazılım kanıtı değildir.")
    }
}

object DeviceStorageScanner {
    private const val MAX_FINDINGS = 120
    private const val PROGRESS_INTERVAL_MS = 400L
    private const val MAX_SCAN_TIME_MS = 110_000L
    private const val MAX_SCAN_BYTES = 200L * 1024L * 1024L
    private const val MAX_FILES = 12_000
    private const val MAX_SINGLE_FILE_BYTES = 64L * 1024L * 1024L

    private val reviewExtensions = listOf(".apk", ".apks", ".xapk", ".dex", ".jar", ".sh", ".js", ".exe", ".bat", ".ps1")
    private val priorityFolders = listOf(
        "Download", "Documents", "Android/media", "Pictures", "DCIM", "Movies", "Music"
    )

    fun scan(
        context: Context,
        isCancelled: () -> Boolean = { false },
        onProgress: (DeviceScanProgress) -> Unit = {}
    ): DeviceScanSummary {
        val scanStart = SystemClock.elapsedRealtime()
        val deadline = scanStart + MAX_SCAN_TIME_MS
        val roots = storageRoots(context)

        // Önce indirilenler, belgeler ve medya/uygulama paylaşım klasörleri;
        // ardından depolamanın kalan erişilebilir dizinleri taranır.
        val pending = ArrayDeque<File>()
        roots.forEach { root ->
            priorityFolders.forEach { relative ->
                val preferred = File(root, relative)
                if (preferred.isDirectory && preferred.canRead()) pending.addLast(preferred)
            }
        }
        roots.forEach { pending.addLast(it) }

        val visited = HashSet<String>()
        val known = ThreatHashStore.load(context.filesDir)
        val findings = mutableListOf<String>()
        var filesSeen = 0
        var filesHashed = 0
        var matches = 0
        var review = 0
        var skippedLarge = 0
        var errors = 0
        var bytesRead = 0L
        var lastUpdate = 0L
        var cancelled = false
        var timeLimitReached = false
        var byteLimitReached = false
        var fileLimitReached = false

        fun addFinding(line: String) {
            if (findings.size < MAX_FINDINGS) findings.add(line)
        }

        fun elapsed(): Long = (SystemClock.elapsedRealtime() - scanStart).coerceAtLeast(0L)

        fun publishProgress(force: Boolean = false) {
            val now = SystemClock.elapsedRealtime()
            if (!force && now - lastUpdate < PROGRESS_INTERVAL_MS) return
            lastUpdate = now
            val spent = elapsed()
            val rate = if (spent > 0L) (bytesRead * 1000L) / spent else 0L
            val timePercent = ((spent * 100L) / MAX_SCAN_TIME_MS).toInt().coerceIn(0, 99)
            onProgress(
                DeviceScanProgress(
                    stage = DeviceScanStage.SCANNING,
                    filesDone = filesHashed,
                    totalFiles = MAX_FILES,
                    bytesDone = bytesRead,
                    totalBytes = MAX_SCAN_BYTES,
                    percent = timePercent,
                    bytesPerSecond = rate,
                    etaMillis = (MAX_SCAN_TIME_MS - spent).coerceAtLeast(0L),
                    elapsedMillis = spent
                )
            )
        }

        scanLoop@ while (pending.isNotEmpty()) {
            if (isCancelled()) { cancelled = true; break }
            if (SystemClock.elapsedRealtime() >= deadline) { timeLimitReached = true; break }
            if (bytesRead >= MAX_SCAN_BYTES) { byteLimitReached = true; break }
            if (filesHashed >= MAX_FILES) { fileLimitReached = true; break }

            val dir = pending.removeFirst()
            val canonical = try { dir.canonicalFile } catch (_: Exception) { errors++; continue }
            if (!visited.add(canonical.path)) continue
            val children = try { canonical.listFiles() } catch (_: Exception) { null }
            if (children == null) { errors++; continue }

            val orderedChildren = children.sortedWith(
                compareBy<File>(
                    { child ->
                        if (child.isFile && reviewExtensions.any { child.name.lowercase(Locale.ROOT).endsWith(it) }) 0
                        else if (child.isDirectory) 1 else 2
                    },
                    { child -> child.name.lowercase(Locale.ROOT) }
                )
            )

            for (file in orderedChildren) {
                if (isCancelled()) { cancelled = true; break@scanLoop }
                if (SystemClock.elapsedRealtime() >= deadline) { timeLimitReached = true; break@scanLoop }
                if (bytesRead >= MAX_SCAN_BYTES) { byteLimitReached = true; break@scanLoop }
                if (filesHashed >= MAX_FILES) { fileLimitReached = true; break@scanLoop }

                val path = file.path.replace('\\\\', '/')
                if (file.isDirectory) {
                    if (!isBlockedDirectory(path) && file.canRead()) pending.addLast(file)
                    continue
                }
                if (!file.isFile) continue

                filesSeen++
                val name = file.name.take(180)
                val lower = name.lowercase(Locale.ROOT)
                if (reviewExtensions.any { lower.endsWith(it) }) {
                    review++
                    addFinding("İNCELE: $name — uzantı kontrolü önerildi.")
                }

                val fileSize = try { file.length() } catch (_: Exception) { -1L }
                if (fileSize < 0L) { errors++; continue }
                val remainingBudget = MAX_SCAN_BYTES - bytesRead
                if (fileSize > MAX_SINGLE_FILE_BYTES || fileSize > remainingBudget) {
                    skippedLarge++
                    continue
                }

                try {
                    val digest = MessageDigest.getInstance("SHA-256")
                    var complete = false
                    file.inputStream().buffered(256 * 1024).use { input ->
                        val buffer = ByteArray(256 * 1024)
                        while (true) {
                            if (isCancelled()) { cancelled = true; break }
                            if (SystemClock.elapsedRealtime() >= deadline) { timeLimitReached = true; break }
                            val available = (MAX_SCAN_BYTES - bytesRead).coerceAtLeast(0L)
                            if (available == 0L) { byteLimitReached = true; break }
                            val readSize = minOf(buffer.size.toLong(), available).toInt()
                            val count = input.read(buffer, 0, readSize)
                            if (count < 0) { complete = true; break }
                            digest.update(buffer, 0, count)
                            bytesRead = safeAdd(bytesRead, count.toLong())
                            publishProgress()
                        }
                    }
                    if (cancelled || timeLimitReached || byteLimitReached) break@scanLoop
                    if (complete) {
                        filesHashed++
                        val hash = digest.digest().joinToString("") { "%02x".format(it) }
                        if (hash in known) {
                            matches++
                            addFinding("TEHDİT LİSTESİ EŞLEŞMESİ: $name (SHA-256: $hash)")
                        }
                    } else {
                        errors++
                    }
                    publishProgress()
                } catch (_: SecurityException) {
                    errors++
                    publishProgress()
                } catch (_: Exception) {
                    errors++
                    publishProgress()
                }
            }
        }

        cancelled = cancelled || isCancelled()
        val elapsedMs = elapsed().coerceAtMost(MAX_SCAN_TIME_MS)
        val summary = DeviceScanSummary(
            filesSeen, filesHashed, matches, review, skippedLarge, errors,
            bytesRead, MAX_SCAN_BYTES, elapsedMs, cancelled,
            timeLimitReached, byteLimitReached, fileLimitReached, findings
        )
        publishProgress(force = true)
        return summary
    }

    private fun storageRoots(context: Context): List<File> {
        val paths = LinkedHashSet<String>()
        try { paths.add(Environment.getExternalStorageDirectory().canonicalPath) } catch (_: Exception) { }
        context.getExternalFilesDirs(null).filterNotNull().forEach { appDir ->
            var volume = appDir
            repeat(4) { volume = volume.parentFile ?: volume }
            try { paths.add(volume.canonicalPath) } catch (_: Exception) { }
        }
        return paths.map { File(it) }.filter { it.isDirectory && it.canRead() }
    }

    private fun isBlockedDirectory(path: String): Boolean {
        val normalized = path.replace('\\\\', '/') + "/"
        return normalized.contains("/Android/data/") || normalized.contains("/Android/obb/")
    }

    private fun safeAdd(current: Long, amount: Long): Long =
        if (amount > 0L && current > Long.MAX_VALUE - amount) Long.MAX_VALUE else current + amount
}
