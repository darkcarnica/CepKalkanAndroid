package com.example.cepkalkan

import android.content.Context
import android.content.pm.PackageManager
import android.os.Environment
import android.os.SystemClock
import java.io.File
import java.io.FileInputStream
import java.io.FileOutputStream
import java.security.MessageDigest
import java.util.ArrayDeque
import java.util.Locale
import java.util.Properties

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
    val elapsedMillis: Long,
    val appsDone: Int,
    val appsTotal: Int
)

data class DeviceScanSummary(
    val filesSeen: Int,
    val filesHashed: Int,
    val appsSeen: Int,
    val appsHashed: Int,
    val cacheHits: Int,
    val headerChecks: Int,
    val matches: Int,
    val reviewExtensions: Int,
    val readErrors: Int,
    val contentBytesRead: Long,
    val discoveredBytes: Long,
    val elapsedMillis: Long,
    val storageInventoryComplete: Boolean,
    val cancelled: Boolean,
    val timeLimitReached: Boolean,
    val findings: List<String>
) {
    val isPartial: Boolean
        get() = cancelled || timeLimitReached || !storageInventoryComplete

    fun report(): String = buildString {
        appendLine(if (cancelled) "Tarama kullanıcı tarafından durduruldu" else if (isPartial) "Hızlı tarama süresi doldu; sonuç kısmi" else "Erişilebilir alanların hızlı kontrolü tamamlandı")
        appendLine("Yüklü uygulama: $appsSeen")
        appendLine("SHA-256 kontrol edilen uygulama APK'sı: $appsHashed")
        appendLine("Depolamada envantere alınan dosya: $filesSeen")
        appendLine("Tam SHA-256 kontrol edilen dosya: $filesHashed")
        appendLine("Önceki taramadan yeniden kullanılan hash: $cacheHits")
        appendLine("Dosya imza başlığı kontrolü: $headerChecks")
        appendLine("Keşfedilen dosyaların toplam boyutu: ${discoveredBytes / (1024L * 1024L)} MB")
        appendLine("Gerçekten okunan içerik: ${contentBytesRead / (1024L * 1024L)} MB")
        appendLine("Yerel tehdit listesi eşleşmesi: $matches")
        appendLine("İncelenmesi önerilen dosya: $reviewExtensions")
        appendLine("Okuma/erişim hatası: $readErrors")
        appendLine("Geçen süre: ${elapsedMillis / 1000L} saniye / 120 saniye hedef")
        if (timeLimitReached) appendLine("İki dakikalık süre doldu. Kalan alanlar sonraki taramada yeniden ele alınacak.")
        if (!storageInventoryComplete) appendLine("Erişilebilir dosya ağacının tamamı bu oturumda dolaşılamadı.")
        if (findings.isNotEmpty()) {
            appendLine()
            appendLine("BULGULAR")
            findings.forEach { appendLine(it) }
        }
        appendLine()
        appendLine("TARAMA YÖNTEMİ: Yüklü uygulamaların APK'ları ve çalıştırılabilir/kurulum dosyaları tam SHA-256 ile kontrol edilir. Diğer dosyalar hızlı taramada dosya bilgisi ve dosya başlığıyla sınıflandırılır. Fotoğraf, video ve belge gibi her dosyanın tüm baytları baştan sona okunmuş değildir. Android'in özel uygulama alanları işletim sistemi tarafından erişime kapalı olabilir. Yerel tehdit listesi eşleşmesi tüm yeni tehditleri bulmayı garanti etmez.")
    }
}

object DeviceStorageScanner {
    private const val MAX_SCAN_TIME_MS = 120_000L
    private const val PROGRESS_INTERVAL_MS = 400L
    private const val HASH_BUFFER_SIZE = 256 * 1024
    private const val HEADER_BUFFER_SIZE = 16 * 1024
    private const val MAX_FINDINGS = 150
    private const val CACHE_FILE_NAME = "ceri_scan_hash_cache.properties"

    private val hashExtensions = setOf(
        ".apk", ".apks", ".xapk", ".dex", ".jar", ".sh", ".js",
        ".exe", ".bat", ".ps1", ".so", ".bin"
    )
    private val reviewExtensions = hashExtensions + setOf(".zip", ".rar", ".7z")
    private val priorityFolders = listOf("Download", "Documents", "Android/media", "Pictures", "DCIM", "Movies", "Music")
    private val suspiciousNameParts = listOf("payload", "dropper", "exploit", "keygen", "crack", "injector")
    private val hexChars = "0123456789abcdef".toCharArray()

    private data class HashOutcome(val hash: String?, val complete: Boolean, val bytesRead: Long)

    fun scan(
        context: Context,
        isCancelled: () -> Boolean = { false },
        onProgress: (DeviceScanProgress) -> Unit = {}
    ): DeviceScanSummary {
        val startedAt = SystemClock.elapsedRealtime()
        val deadline = startedAt + MAX_SCAN_TIME_MS
        val knownHashes = ThreatHashStore.load(context.filesDir)
        val cache = loadCache(context)
        val visitedDirectories = HashSet<String>()
        val processedPaths = HashSet<String>()
        val discoveredPaths = HashSet<String>()
        val findings = mutableListOf<String>()

        var filesSeen = 0
        var filesHashed = 0
        var appsSeen = 0
        var appsHashed = 0
        var cacheHits = 0
        var headerChecks = 0
        var matches = 0
        var review = 0
        var readErrors = 0
        var contentBytesRead = 0L
        var discoveredBytes = 0L
        var lastProgressAt = 0L
        var cancelled = false
        var timeLimitReached = false
        var storageInventoryComplete = false

        fun elapsed(): Long = (SystemClock.elapsedRealtime() - startedAt).coerceAtLeast(0L)
        fun outOfTime(): Boolean = SystemClock.elapsedRealtime() >= deadline
        fun addFinding(value: String) {
            if (findings.size < MAX_FINDINGS) findings.add(value)
        }
        fun countDiscovered(file: File) {
            if (!discoveredPaths.add(file.path)) return
            val size = try { file.length() } catch (_: Exception) { -1L }
            if (size > 0L) discoveredBytes = safeAdd(discoveredBytes, size)
        }
        fun publish(force: Boolean = false) {
            val now = SystemClock.elapsedRealtime()
            if (!force && now - lastProgressAt < PROGRESS_INTERVAL_MS) return
            lastProgressAt = now
            val spent = elapsed()
            val rate = if (spent > 0L) contentBytesRead * 1000L / spent else 0L
            val timePercent = (spent * 100L / MAX_SCAN_TIME_MS).toInt().coerceIn(0, 100)
            onProgress(
                DeviceScanProgress(
                    stage = DeviceScanStage.SCANNING,
                    filesDone = filesSeen,
                    totalFiles = 0,
                    bytesDone = contentBytesRead,
                    totalBytes = discoveredBytes,
                    percent = timePercent,
                    bytesPerSecond = rate,
                    etaMillis = (MAX_SCAN_TIME_MS - spent).coerceAtLeast(0L),
                    elapsedMillis = spent,
                    appsDone = appsHashed + cacheHits,
                    appsTotal = appsSeen
                )
            )
        }
        fun cacheKey(path: String): String = toHex(
            MessageDigest.getInstance("SHA-256").digest(path.toByteArray(Charsets.UTF_8))
        )
        fun cachedHash(file: File): String? {
            val saved = cache.getProperty(cacheKey(file.path)) ?: return null
            val pieces = saved.split('|')
            if (pieces.size != 3) return null
            if (pieces[0].toLongOrNull() != file.length()) return null
            if (pieces[1].toLongOrNull() != file.lastModified()) return null
            return pieces[2]
        }
        fun rememberHash(file: File, hash: String) {
            cache.setProperty(cacheKey(file.path), "${file.length()}|${file.lastModified()}|$hash")
        }
        fun fullHash(file: File): HashOutcome {
            val digest = MessageDigest.getInstance("SHA-256")
            var countRead = 0L
            var complete = false
            file.inputStream().buffered(HASH_BUFFER_SIZE).use { input ->
                val buffer = ByteArray(HASH_BUFFER_SIZE)
                while (true) {
                    if (isCancelled() || outOfTime()) break
                    val count = input.read(buffer)
                    if (count < 0) {
                        complete = true
                        break
                    }
                    digest.update(buffer, 0, count)
                    countRead = safeAdd(countRead, count.toLong())
                }
            }
            return HashOutcome(if (complete) toHex(digest.digest()) else null, complete, countRead)
        }
        fun inspectFile(file: File, installedApk: Boolean) {
            if (isCancelled()) { cancelled = true; return }
            if (outOfTime()) { timeLimitReached = true; return }
            if (!file.isFile || !file.canRead()) { readErrors++; return }

            countDiscovered(file)
            val lowerName = file.name.lowercase(Locale.ROOT)
            val ext = file.extension.lowercase(Locale.ROOT).let { if (it.isEmpty()) "" else ".$it" }
            val highRiskType = ext in hashExtensions
            val suggestedReview = ext in reviewExtensions || suspiciousNameParts.any { lowerName.contains(it) }
            if (suggestedReview) {
                review++
                addFinding("İNCELE: ${file.name.take(160)} — türü veya adı nedeniyle kontrol önerildi.")
            }

            val oldHash = if (installedApk || highRiskType) cachedHash(file) else null
            if (oldHash != null) {
                cacheHits++
                filesHashed++
                if (installedApk) appsHashed++
                if (oldHash in knownHashes) {
                    matches++
                    addFinding("TEHDİT LİSTESİ EŞLEŞMESİ: ${file.name.take(160)} (SHA-256: $oldHash)")
                }
                return
            }

            var hashRequired = installedApk || highRiskType
            if (!hashRequired) {
                try {
                    val header = ByteArray(HEADER_BUFFER_SIZE)
                    val read = file.inputStream().use { it.read(header) }
                    if (read > 0) {
                        contentBytesRead = safeAdd(contentBytesRead, read.toLong())
                        headerChecks++
                        hashRequired = isExecutableHeader(header, read)
                    }
                } catch (_: SecurityException) {
                    readErrors++
                    return
                } catch (_: Exception) {
                    readErrors++
                    return
                }
            }

            if (!hashRequired || outOfTime()) {
                if (outOfTime()) timeLimitReached = true
                return
            }

            try {
                val outcome = fullHash(file)
                contentBytesRead = safeAdd(contentBytesRead, outcome.bytesRead)
                if (!outcome.complete) {
                    if (isCancelled()) cancelled = true else timeLimitReached = true
                    return
                }
                val hash = outcome.hash ?: return
                filesHashed++
                if (installedApk) appsHashed++
                rememberHash(file, hash)
                if (hash in knownHashes) {
                    matches++
                    addFinding("TEHDİT LİSTESİ EŞLEŞMESİ: ${file.name.take(160)} (SHA-256: $hash)")
                }
            } catch (_: SecurityException) {
                readErrors++
            } catch (_: Exception) {
                readErrors++
            }
        }

        // Aşama 1: Android'e görünür kurulu uygulamaların APK kaynakları.
        val applications = try {
            context.packageManager.getInstalledApplications(PackageManager.GET_META_DATA)
        } catch (_: Exception) {
            emptyList()
        }
        appsSeen = applications.size
        for (app in applications) {
            if (isCancelled()) { cancelled = true; break }
            if (outOfTime()) { timeLimitReached = true; break }
            val apkPaths = ArrayList<String>()
            try { if (app.sourceDir != null) apkPaths.add(app.sourceDir) } catch (_: Exception) { }
            try { app.splitSourceDirs?.forEach { apkPaths.add(it) } } catch (_: Exception) { }
            for (path in apkPaths.distinct()) {
                if (isCancelled()) { cancelled = true; break }
                if (outOfTime()) { timeLimitReached = true; break }
                val apk = File(path)
                if (apk.isFile && processedPaths.add(apk.path)) inspectFile(apk, true)
                publish()
            }
            if (cancelled || timeLimitReached) break
        }

        // Aşama 2: Erişilebilir paylaşılan depolamadaki tüm dosya/dizin girdileri.
        if (!cancelled && !timeLimitReached) {
            val roots = storageRoots(context)
            val directories = ArrayDeque<File>()
            roots.forEach { root ->
                priorityFolders.forEach { relative ->
                    val preferred = File(root, relative)
                    if (preferred.isDirectory && preferred.canRead()) directories.addLast(preferred)
                }
            }
            roots.forEach { directories.addLast(it) }

            while (directories.isNotEmpty()) {
                if (isCancelled()) { cancelled = true; break }
                if (outOfTime()) { timeLimitReached = true; break }
                val dir = directories.removeFirst()
                val canonical = try { dir.canonicalFile } catch (_: Exception) { readErrors++; continue }
                if (!visitedDirectories.add(canonical.path)) continue
                val children = try { canonical.listFiles() } catch (_: Exception) { null }
                if (children == null) { readErrors++; continue }

                val ordered = children.sortedWith(
                    compareBy<File>(
                        { child ->
                            val childExt = child.extension.lowercase(Locale.ROOT).let { if (it.isEmpty()) "" else ".$it" }
                            if (child.isFile && childExt in reviewExtensions) 0
                            else if (child.isDirectory) 1 else 2
                        },
                        { child -> child.name.lowercase(Locale.ROOT) }
                    )
                )

                for (child in ordered) {
                    if (isCancelled()) { cancelled = true; break }
                    if (outOfTime()) { timeLimitReached = true; break }
                    if (child.isDirectory) {
                        if (!isBlockedDirectory(child.path) && child.canRead()) directories.addLast(child)
                    } else if (child.isFile) {
                        filesSeen++
                        if (processedPaths.add(child.path)) inspectFile(child, false)
                        publish()
                    }
                }
                if (cancelled || timeLimitReached) break
            }
            storageInventoryComplete = roots.isNotEmpty() && directories.isEmpty() && !cancelled && !timeLimitReached
        }

        cancelled = cancelled || isCancelled()
        timeLimitReached = timeLimitReached || outOfTime()
        saveCache(context, cache)
        publish(force = true)

        return DeviceScanSummary(
            filesSeen = filesSeen,
            filesHashed = filesHashed,
            appsSeen = appsSeen,
            appsHashed = appsHashed,
            cacheHits = cacheHits,
            headerChecks = headerChecks,
            matches = matches,
            reviewExtensions = review,
            readErrors = readErrors,
            contentBytesRead = contentBytesRead,
            discoveredBytes = discoveredBytes,
            elapsedMillis = elapsed(),
            storageInventoryComplete = storageInventoryComplete,
            cancelled = cancelled,
            timeLimitReached = timeLimitReached,
            findings = findings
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
        if (count >= 2 && bytes[0] == 'P'.code.toByte() && bytes[1] == 'K'.code.toByte()) return true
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

    private fun loadCache(context: Context): Properties {
        val properties = Properties()
        val file = File(context.filesDir, CACHE_FILE_NAME)
        if (file.isFile) {
            try { FileInputStream(file).use { properties.load(it) } } catch (_: Exception) { }
        }
        return properties
    }

    private fun saveCache(context: Context, cache: Properties) {
        val target = File(context.filesDir, CACHE_FILE_NAME)
        val temp = File(context.filesDir, "$CACHE_FILE_NAME.tmp")
        try {
            FileOutputStream(temp).use { cache.store(it, "Ceri verified file hashes") }
            if (!temp.renameTo(target)) {
                temp.copyTo(target, overwrite = true)
                temp.delete()
            }
        } catch (_: Exception) {
            temp.delete()
        }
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
        val normalized = path.replace(File.separatorChar, '/') + "/"
        return normalized.contains("/Android/data/") || normalized.contains("/Android/obb/")
    }

    private fun safeAdd(current: Long, amount: Long): Long =
        if (amount > 0L && current > Long.MAX_VALUE - amount) Long.MAX_VALUE else current + amount
}
