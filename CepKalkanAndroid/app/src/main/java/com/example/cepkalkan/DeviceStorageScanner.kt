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
    val etaMillis: Long?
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
    val cancelled: Boolean,
    val findings: List<String>
) {
    fun report(): String = buildString {
        appendLine(if (cancelled) "Cihaz taraması kullanıcı tarafından durduruldu" else "Cihaz taraması tamamlandı")
        appendLine("Bulunan dosya: $filesSeen / taramada sayılan dosya")
        appendLine("SHA-256 hesaplanan: $filesHashed")
        appendLine("Yerel tehdit listesi eşleşmesi: $matches")
        appendLine("İncelenmesi önerilen uzantı: $reviewExtensions")
        appendLine("Boyut nedeniyle atlanan: $skippedLarge")
        appendLine("Okuma hatası: $readErrors")
        appendLine("Okunan veri: ${bytesRead / (1024L * 1024L)} MB")
        appendLine("Bulunan toplam veri: ${totalBytes / (1024L * 1024L)} MB")
        if (findings.isNotEmpty()) {
            appendLine()
            appendLine("BULGULAR")
            findings.forEach { appendLine(it) }
        }
        appendLine()
        appendLine("Not: Tarama Android'in erişim izni verdiği ortak depolama alanıyla sınırlıdır. Sistem ve diğer uygulamaların özel verileri taranmaz. Uzantı uyarısı tek başına zararlı yazılım kanıtı değildir.")
    }
}

object DeviceStorageScanner {
    private const val MAX_FINDINGS = 120
    private const val PROGRESS_INTERVAL_MS = 250L
    private val reviewExtensions = listOf(".apk", ".apks", ".xapk", ".dex", ".jar", ".sh", ".js", ".exe", ".bat", ".ps1")

    fun scan(
        context: Context,
        isCancelled: () -> Boolean = { false },
        onProgress: (DeviceScanProgress) -> Unit = {}
    ): DeviceScanSummary {
        val roots = storageRoots(context)
        var inventoryFiles = 0
        var inventoryBytes = 0L
        var inventoryErrors = 0
        var inventoryLastUpdate = 0L
        val inventoryStack = ArrayDeque<File>()
        roots.forEach { inventoryStack.add(it) }
        val inventoryVisited = HashSet<String>()

        // Pass 1: inventory only. No file contents are read in this pass.
        inventoryLoop@ while (inventoryStack.isNotEmpty()) {
            if (isCancelled()) break
            val dir = inventoryStack.removeLast()
            val canonical = try { dir.canonicalFile } catch (_: Exception) { inventoryErrors++; continue }
            if (!inventoryVisited.add(canonical.path)) continue
            val children = try { canonical.listFiles() } catch (_: Exception) { null }
            if (children == null) { inventoryErrors++; continue }
            for (file in children) {
                if (isCancelled()) break@inventoryLoop
                val path = file.path.replace('\\\\', '/')
                if (file.isDirectory) {
                    if (isBlockedDirectory(path)) continue
                    if (file.canRead()) inventoryStack.add(file)
                    continue
                }
                if (!file.isFile) continue
                inventoryFiles++
                val length = try { file.length() } catch (_: Exception) { -1L }
                if (length >= 0L) inventoryBytes = safeAdd(inventoryBytes, length)
                val now = SystemClock.elapsedRealtime()
                if (now - inventoryLastUpdate >= PROGRESS_INTERVAL_MS) {
                    inventoryLastUpdate = now
                    onProgress(DeviceScanProgress(
                        stage = DeviceScanStage.COUNTING,
                        filesDone = inventoryFiles,
                        totalFiles = 0,
                        bytesDone = 0L,
                        totalBytes = 0L,
                        percent = null,
                        bytesPerSecond = 0L,
                        etaMillis = null
                    ))
                }
            }
        }

        if (isCancelled()) {
            return DeviceScanSummary(0, 0, 0, 0, 0, inventoryErrors, 0L, inventoryBytes, true, emptyList())
        }

        val known = ThreatHashStore.load(context.filesDir)
        val findings = mutableListOf<String>()
        var filesSeen = 0
        var filesHashed = 0
        var matches = 0
        var review = 0
        var skippedLarge = 0
        var errors = inventoryErrors
        var bytesRead = 0L
        var lastUpdate = 0L
        val scanStart = SystemClock.elapsedRealtime()
        val stack = ArrayDeque<File>()
        roots.forEach { stack.add(it) }
        val visited = HashSet<String>()
        var cancelled = false

        fun addFinding(line: String) {
            if (findings.size < MAX_FINDINGS) findings.add(line)
        }

        fun publishProgress(force: Boolean = false, bytesPerSecondHint: Long? = null) {
            val now = SystemClock.elapsedRealtime()
            if (!force && now - lastUpdate < PROGRESS_INTERVAL_MS) return
            lastUpdate = now
            val elapsed = (now - scanStart).coerceAtLeast(1L)
            val rate = bytesPerSecondHint ?: ((bytesRead.toDouble() * 1000.0) / elapsed).toLong()
            val percent = if (inventoryBytes > 0L) {
                ((bytesRead.toDouble() * 100.0) / inventoryBytes.toDouble()).toInt().coerceIn(0, 99)
            } else if (inventoryFiles > 0) {
                ((filesHashed.toDouble() * 100.0) / inventoryFiles.toDouble()).toInt().coerceIn(0, 99)
            } else 0
            val remaining = (inventoryBytes - bytesRead).coerceAtLeast(0L)
            val eta = if (rate > 0L) ((remaining.toDouble() * 1000.0) / rate).toLong() else null
            onProgress(DeviceScanProgress(
                stage = DeviceScanStage.SCANNING,
                filesDone = filesSeen,
                totalFiles = inventoryFiles,
                bytesDone = bytesRead,
                totalBytes = inventoryBytes,
                percent = percent,
                bytesPerSecond = rate,
                etaMillis = eta
            ))
        }

        scanLoop@ while (stack.isNotEmpty()) {
            if (isCancelled()) { cancelled = true; break }
            val dir = stack.removeLast()
            val canonical = try { dir.canonicalFile } catch (_: Exception) { errors++; continue }
            if (!visited.add(canonical.path)) continue
            val children = try { canonical.listFiles() } catch (_: Exception) { null }
            if (children == null) { errors++; continue }
            for (file in children) {
                if (isCancelled()) { cancelled = true; break@scanLoop }
                val path = file.path.replace('\\\\', '/')
                if (file.isDirectory) {
                    if (isBlockedDirectory(path)) continue
                    if (file.canRead()) stack.add(file)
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
                try {
                    val digest = MessageDigest.getInstance("SHA-256")
                    var fileCompleted = false
                    file.inputStream().buffered().use { input ->
                        val buffer = ByteArray(32 * 1024)
                        while (true) {
                            if (isCancelled()) { cancelled = true; break }
                            val n = input.read(buffer)
                            if (n < 0) { fileCompleted = true; break }
                            digest.update(buffer, 0, n)
                            bytesRead = safeAdd(bytesRead, n.toLong())
                            publishProgress()
                        }
                    }
                    if (cancelled) break@scanLoop
                    if (fileCompleted) {
                        filesHashed++
                        val hash = digest.digest().joinToString("") { "%02x".format(it) }
                        if (hash in known) {
                            matches++
                            addFinding("TEHDİT LİSTESİ EŞLEŞMESİ: $name (SHA-256: $hash)")
                        }
                    } else {
                        errors++
                    }
                    publishProgress(force = true)
                } catch (_: SecurityException) {
                    errors++
                    publishProgress(force = true)
                } catch (_: Exception) {
                    errors++
                    publishProgress(force = true)
                }
            }
        }

        cancelled = cancelled || isCancelled()
        val summary = DeviceScanSummary(
            filesSeen, filesHashed, matches, review, skippedLarge, errors,
            bytesRead, inventoryBytes, cancelled, findings
        )
        if (!cancelled) {
            onProgress(DeviceScanProgress(
                DeviceScanStage.SCANNING,
                filesSeen,
                inventoryFiles,
                bytesRead,
                inventoryBytes,
                100,
                ((bytesRead.toDouble() * 1000.0) / (SystemClock.elapsedRealtime() - scanStart).coerceAtLeast(1L)).toLong(),
                0L
            ))
        } else {
            publishProgress(force = true)
        }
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
