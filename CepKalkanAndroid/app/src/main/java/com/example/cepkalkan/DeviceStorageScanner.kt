package com.example.cepkalkan

import android.content.Context
import android.os.Environment
import java.io.File
import java.security.MessageDigest
import java.util.ArrayDeque
import java.util.Locale

data class DeviceScanSummary(
    val filesSeen: Int,
    val filesHashed: Int,
    val matches: Int,
    val reviewExtensions: Int,
    val skippedLarge: Int,
    val readErrors: Int,
    val bytesRead: Long,
    val reachedLimit: Boolean,
    val findings: List<String>
) {
    fun report(): String = buildString {
        appendLine("Cihaz taraması tamamlandı")
        appendLine("İncelenen dosya: $filesSeen")
        appendLine("SHA-256 hesaplanan: $filesHashed")
        appendLine("Yerel tehdit listesi eşleşmesi: $matches")
        appendLine("İncelenmesi önerilen uzantı: $reviewExtensions")
        appendLine("Boyut sınırını aşan: $skippedLarge")
        appendLine("Okuma hatası: $readErrors")
        appendLine("Okunan veri: ${bytesRead / (1024L * 1024L)} MB")
        if (reachedLimit) appendLine("UYARI: Güvenlik amaçlı tarama sınırına ulaşıldı; erişilebilir alanın tamamı taranamadı.")
        if (findings.isNotEmpty()) {
            appendLine()
            appendLine("BULGULAR")
            findings.forEach { appendLine(it) }
        }
        appendLine()
        appendLine("Not: Bu tarama erişim izni verilen ortak depolama alanıyla sınırlıdır. Android sistem/uygulama özel verileri taranmaz. Uzantı uyarısı tek başına zararlı yazılım kanıtı değildir.")
    }
}

object DeviceStorageScanner {
    private const val MAX_FILES = 50_000
    private const val MAX_ENTRIES = 100_000
    private const val MAX_TOTAL_BYTES = 4L * 1024L * 1024L * 1024L
    private const val MAX_FILE_BYTES = 512L * 1024L * 1024L
    private const val MAX_FINDINGS = 120
    private val reviewExtensions = listOf(".apk", ".apks", ".xapk", ".dex", ".jar", ".sh", ".js", ".exe", ".bat", ".ps1")

    fun scan(context: Context): DeviceScanSummary {
        var filesSeen = 0
        var filesHashed = 0
        var matches = 0
        var review = 0
        var skippedLarge = 0
        var errors = 0
        var bytesRead = 0L
        var entries = 0
        var reachedLimit = false
        val findings = mutableListOf<String>()
        val known = ThreatHashStore.load(context.filesDir)
        val roots = LinkedHashSet<String>()
        roots.add(Environment.getExternalStorageDirectory().canonicalPath)
        context.getExternalFilesDirs(null).filterNotNull().forEach { appDir ->
            var volume = appDir
            repeat(4) { volume = volume.parentFile ?: volume }
            try { roots.add(volume.canonicalPath) } catch (_: Exception) { }
        }

        val stack = ArrayDeque<File>()
        roots.forEach { path ->
            val root = File(path)
            if (root.isDirectory && root.canRead()) stack.add(root)
        }
        val visited = HashSet<String>()
        while (stack.isNotEmpty() && !reachedLimit) {
            val dir = stack.removeLast()
            val canonical = try { dir.canonicalFile } catch (_: Exception) { errors++; continue }
            if (!visited.add(canonical.path)) continue
            val children = try { canonical.listFiles() } catch (_: Exception) { null }
            if (children == null) { errors++; continue }
            for (file in children) {
                entries++
                if (entries > MAX_ENTRIES || filesSeen >= MAX_FILES || bytesRead >= MAX_TOTAL_BYTES) {
                    reachedLimit = true
                    break
                }
                val name = file.name.take(180)
                val path = file.path.replace('\\\\', '/')
                // Android restricts these app-private trees on modern Android; skip them explicitly.
                if (file.isDirectory) {
                    if (name == "Android" && file.parentFile?.name == null) continue
                    if (path.contains("/Android/data/") || path.contains("/Android/obb/")) continue
                    if (file.canRead()) stack.add(file)
                    continue
                }
                if (!file.isFile) continue
                filesSeen++
                val lower = name.lowercase(Locale.ROOT)
                if (reviewExtensions.any { lower.endsWith(it) }) {
                    review++
                    if (findings.size < MAX_FINDINGS) findings.add("İNCELE: $name — uzantı kontrolü önerildi.")
                }
                val length = try { file.length() } catch (_: Exception) { -1L }
                if (length < 0L) { errors++; continue }
                if (length > MAX_FILE_BYTES) { skippedLarge++; continue }
                val remaining = MAX_TOTAL_BYTES - bytesRead
                if (length > remaining) { reachedLimit = true; break }
                try {
                    val digest = MessageDigest.getInstance("SHA-256")
                    var count = 0L
                    file.inputStream().buffered().use { input ->
                        val buffer = ByteArray(32 * 1024)
                        while (true) {
                            val n = input.read(buffer)
                            if (n < 0) break
                            count += n
                            if (count > MAX_FILE_BYTES || count > remaining) {
                                reachedLimit = true
                                break
                            }
                            digest.update(buffer, 0, n)
                        }
                    }
                    if (reachedLimit && count > remaining) break
                    bytesRead += count
                    filesHashed++
                    val hash = digest.digest().joinToString("") { "%02x".format(it) }
                    if (hash in known) {
                        matches++
                        if (findings.size < MAX_FINDINGS) findings.add("TEHDİT LİSTESİ EŞLEŞMESİ: $name (SHA-256: $hash)")
                    }
                } catch (_: SecurityException) {
                    errors++
                } catch (_: Exception) {
                    errors++
                }
            }
        }
        return DeviceScanSummary(filesSeen, filesHashed, matches, review, skippedLarge, errors, bytesRead, reachedLimit, findings)
    }
}
