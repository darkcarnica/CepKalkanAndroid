package com.example.cepkalkan

import android.content.ContentResolver
import android.net.Uri
import android.provider.DocumentsContract
import java.io.File
import java.security.MessageDigest
import java.text.ParsePosition
import java.text.SimpleDateFormat
import java.util.Date
import java.util.Locale
import java.util.TimeZone

/**
 * Keeps manually imported and online SHA-256 indicators separate.
 * A failed or incomplete online refresh never replaces the last known-good database.
 */
object ThreatHashStore {
    private const val MAX_MANUAL_DATABASE_BYTES = 1_048_576L
    private const val MAX_ONLINE_DATABASE_BYTES = 2_097_152L
    private const val MIN_ONLINE_SHA256_HASHES = 50
    private const val MAX_ONLINE_SHA256_HASHES = 100_000
    private const val ONLINE_FILE_NAME = "threat-hashes-online.txt"
    private const val ANDROID_APK_FILE_NAME = "threat-hashes-android-apk.txt"
    private const val MANUAL_FILE_NAME = "threat-hashes.txt"
    private const val ANDROID_APK_SCOPE_MARKER =
        "# Scope: exact file_type=apk records first seen within the last 14 days"

    private const val MAX_FEED_AGE_MILLIS = 14L * 24L * 60L * 60L * 1000L
    private const val DAY_MILLIS = 24L * 60L * 60L * 1000L
    private val databaseLock = Any()

    fun file(filesDir: File): File = File(filesDir, MANUAL_FILE_NAME)
    private fun onlineFile(filesDir: File): File = File(filesDir, ONLINE_FILE_NAME)
    private fun androidApkFile(filesDir: File): File = File(filesDir, ANDROID_APK_FILE_NAME)

    /** SHA-256 entries from manual and general IOC sources (informational only for malware verdicts). */
    fun load(filesDir: File): Set<String> = synchronized(databaseLock) {
        val result = LinkedHashSet<String>()
        result.addAll(readHashes(file(filesDir), MAX_MANUAL_DATABASE_BYTES))
        result.addAll(readHashes(onlineFile(filesDir), MAX_ONLINE_DATABASE_BYTES))
        result
    }

    /**
     * Only user-imported hashes and the separately validated MalwareBazaar APK feed
     * may create a confirmed malware verdict. The generic IOC feed is intentionally excluded.
     */
    fun loadForThreatDetection(filesDir: File): Set<String> = synchronized(databaseLock) {
        val result = LinkedHashSet<String>()
        result.addAll(readHashes(file(filesDir), MAX_MANUAL_DATABASE_BYTES))
        result.addAll(readHashes(androidApkFile(filesDir), MAX_ONLINE_DATABASE_BYTES))
        result
    }

    /** Import a server-normalized MalwareBazaar APK feed; Auth-Key never belongs in the app. */
    fun replaceAndroidApkOnline(filesDir: File, text: String): Int {
        require(text.toByteArray(Charsets.UTF_8).size in 1..MAX_ONLINE_DATABASE_BYTES) {
            "Android APK tehdit listesi boş veya 2 MB sınırını aşıyor."
        }
        require(text.lineSequence().any { it.trim() == "# Source: MalwareBazaar Community API (abuse.ch)" }) {
            "Kaynak MalwareBazaar olarak doğrulanmadı; eski Android APK listesi korundu."
        }
        require(text.lineSequence().any { it.trim() == ANDROID_APK_SCOPE_MARKER }) {
            "Liste Android APK kapsamını belirtmiyor; eski liste korundu."
        }
        val generatedLine = text.lineSequence().firstOrNull { it.startsWith("# Generated:") }
            ?: error("Android APK kaynak verisinin oluşturulma tarihi yok.")
        val generatedText = generatedLine.substringAfter(':').trim().removeSuffix(" UTC").trim()
        val parser = SimpleDateFormat("yyyy-MM-dd'T'HH:mm:ss'Z'", Locale.US).apply {
            timeZone = TimeZone.getTimeZone("UTC")
            isLenient = false
        }
        val position = ParsePosition(0)
        val parsed = parser.parse(generatedText, position)
        require(parsed != null && position.index == generatedText.length && position.errorIndex < 0) {
            "Android APK veri tabanının tarih alanı okunamadı."
        }
        val generatedAt = parsed.time
        val now = System.currentTimeMillis()
        require(generatedAt <= now + DAY_MILLIS) { "Android APK kaynağının tarihi gelecekte görünüyor." }
        require(now - generatedAt <= MAX_FEED_AGE_MILLIS) { "Android APK kaynağı 14 günden eski; önceki liste korunuyor." }

        val hashes = ArrayList<String>()
        text.lineSequence().forEach { raw ->
            val line = raw.trim().lowercase(Locale.ROOT)
            if (line.isEmpty() || line.startsWith("#")) return@forEach
            require(line.matches(Regex("[0-9a-f]{64}"))) {
                "Android APK listesinde geçersiz SHA-256 satırı var; eski liste korundu."
            }
            hashes += line
        }
        val unique = hashes.distinct()
        require(unique.size in 10..MAX_ONLINE_SHA256_HASHES) {
            "Android APK listesinde yeterli doğrulanmış kayıt yok (${unique.size}); eski liste korundu."
        }
        val oldCount = readHashes(androidApkFile(filesDir), MAX_ONLINE_DATABASE_BYTES).size
        if (oldCount >= 10 && unique.size < oldCount / 4) {
            error("Yeni Android APK listesi önceki listenin dörtte birinden küçük; eski liste korundu.")
        }
        val payload = buildString {
            appendLine("# Ceri Android APK threat SHA-256 database")
            appendLine("# Source: MalwareBazaar Community API (abuse.ch)")
            appendLine(ANDROID_APK_SCOPE_MARKER)
            appendLine("# Generated: ${formatUtc(generatedAt)}")
            appendLine("# Downloaded: ${formatUtc(now)}")
            appendLine("# SHA-256 count: ${unique.size}")
            unique.forEach { appendLine(it) }
        }
        atomicReplace(androidApkFile(filesDir), payload)
        return unique.size
    }

    fun shouldRefreshAndroidApkOnline(filesDir: File): Boolean {
        val database = androidApkFile(filesDir)
        return !database.isFile || database.length() == 0L ||
            System.currentTimeMillis() - database.lastModified() >= DAY_MILLIS
    }

    fun replace(filesDir: File, text: String): Int {
        require(text.toByteArray(Charsets.UTF_8).size <= MAX_MANUAL_DATABASE_BYTES) {
            "Elle içe aktarılan imza listesi en fazla 1 MB olabilir."
        }
        val hashes = text.lineSequence()
            .map { it.substringBefore('#').trim().lowercase(Locale.ROOT) }
            .filter { it.isNotEmpty() }
            .toList()
        val invalid = hashes.filterNot { it.matches(Regex("[0-9a-f]{64}")) }
        require(invalid.isEmpty()) { "Geçersiz SHA-256 satırı var: ${invalid.firstOrNull() ?: "bilinmiyor"}" }
        require(hashes.isNotEmpty()) { "Listede geçerli SHA-256 kaydı bulunamadı." }
        val unique = hashes.distinct()
        atomicReplace(file(filesDir), unique.joinToString("\n", postfix = "\n"))
        return unique.size
    }

    /**
     * Accepts the published ThreatCluster plain-text hash feed.
     * Only SHA-256 rows are used; MD5 and SHA-1 rows are deliberately ignored.
     */
    fun replaceOnline(filesDir: File, text: String): Int {
        require(text.toByteArray(Charsets.UTF_8).size in 1..MAX_ONLINE_DATABASE_BYTES) {
            "Çevrimiçi veri tabanı boyut sınırını aşıyor veya boş."
        }

        val generatedLine = text.lineSequence().firstOrNull { it.startsWith("# Generated:") }
            ?: error("Kaynak veri tabanında oluşturulma tarihi bulunamadı.")
        val generatedText = generatedLine.substringAfter(':').trim().removeSuffix(" UTC").trim()
        val parser = SimpleDateFormat("yyyy-MM-dd'T'HH:mm:ss'Z'", Locale.US).apply {
            timeZone = TimeZone.getTimeZone("UTC")
            isLenient = false
        }
        val parsePosition = ParsePosition(0)
        val parsedGeneratedAt = parser.parse(generatedText, parsePosition)
        require(
            parsedGeneratedAt != null &&
                parsePosition.index == generatedText.length &&
                parsePosition.errorIndex < 0
        ) { "Kaynak veri tabanının tarihi okunamadı veya tarih alanında fazladan karakter var." }
        val generatedAt = parsedGeneratedAt.time
        val now = System.currentTimeMillis()
        require(generatedAt <= now + DAY_MILLIS) { "Kaynak veri tabanının tarihi gelecekte görünüyor." }
        require(now - generatedAt <= MAX_FEED_AGE_MILLIS) { "Kaynak veri tabanı 14 günden eski; eski liste korunuyor." }

        val allHashes = ArrayList<String>()
        for (rawLine in text.lineSequence()) {
            val line = rawLine.trim().lowercase(Locale.ROOT)
            if (line.isEmpty() || line.startsWith("#")) continue
            require(line.matches(Regex("[0-9a-f]{32}|[0-9a-f]{40}|[0-9a-f]{64}"))) {
                "Kaynak dosyada geçersiz gösterge satırı var; eski liste korunuyor."
            }
            if (line.length == 64) allHashes.add(line)
        }

        val unique = allHashes.distinct()
        require(unique.size in MIN_ONLINE_SHA256_HASHES..MAX_ONLINE_SHA256_HASHES) {
            "Kaynakta beklenen aralıkta SHA-256 kaydı yok (${unique.size}); eski liste korunuyor."
        }

        val oldCount = readHashes(onlineFile(filesDir), MAX_ONLINE_DATABASE_BYTES).size
        if (oldCount >= MIN_ONLINE_SHA256_HASHES && unique.size < oldCount / 4) {
            error("Yeni liste önceki listenin dörtte birinden küçük; olası kaynak hatası nedeniyle eski liste korundu.")
        }

        val downloadedAt = formatUtc(now)
        val generatedAtText = formatUtc(generatedAt)
        val payload = buildString {
            appendLine("# Çeri online threat hash database")
            appendLine("# Source: ThreatCluster Public Feeds / Jam0k Public-Feeds-IOCs")
            appendLine("# Scope: Generic hash IOC feed; not independently validated as Android-APK-only malware hashes.")
            appendLine("# License: GPL-3.0; attribution retained")
            appendLine("# Generated: $generatedAtText")
            appendLine("# Downloaded: $downloadedAt")
            appendLine("# SHA-256 count: ${unique.size}")
            unique.forEach { appendLine(it) }
        }
        atomicReplace(onlineFile(filesDir), payload)
        return unique.size
    }

    fun shouldRefreshOnline(filesDir: File): Boolean {
        val database = onlineFile(filesDir)
        return !database.isFile || database.length() == 0L ||
            System.currentTimeMillis() - database.lastModified() >= DAY_MILLIS
    }

    fun describe(filesDir: File): String = synchronized(databaseLock) {
        val manualCount = readHashes(file(filesDir), MAX_MANUAL_DATABASE_BYTES).size
        val online = onlineFile(filesDir)
        val onlineHashes = readHashes(online, MAX_ONLINE_DATABASE_BYTES)
        val apkFeed = androidApkFile(filesDir)
        val apkHashes = readHashes(apkFeed, MAX_ONLINE_DATABASE_BYTES)
        val apkGenerated = if (apkFeed.isFile) apkFeed.useLines { lines -> lines.firstOrNull { it.startsWith("# Generated:") }?.substringAfter(':')?.trim() } else null
        val genericInfo = if (!online.isFile || onlineHashes.isEmpty()) {
            "Genel IOC hash listesi: kullanılmıyor / indirilmedi."
        } else {
            "Genel IOC hash listesi: ${onlineHashes.size} kayıt; yalnızca yardımcı gösterge, tek başına doğrulanmış zararlı hükmü üretmez."
        }
        if (!apkFeed.isFile || apkHashes.isEmpty()) {
            return@synchronized "Android APK zararlı yazılım listesi henüz kurulmadı.\nElle eklenen SHA-256 kaydı: $manualCount\n$genericInfo"
        }
        val downloaded = apkFeed.useLines { lines ->
            lines.firstOrNull { it.startsWith("# Downloaded:") }?.substringAfter(':')?.trim()
        } ?: "Bilinmiyor"
        "Android APK zararlı yazılım kaynağı: MalwareBazaar · ${apkHashes.size} SHA-256\nKaynak verinin tarihi: ${apkGenerated ?: "Bilinmiyor"}\nSon indirme: $downloaded\nElle eklenen SHA-256 kaydı: $manualCount\n$genericInfo"
    }

    private fun readHashes(file: File, maxBytes: Long): Set<String> {
        if (!file.isFile || file.length() !in 1..maxBytes) return emptySet()
        return try {
            file.readLines(Charsets.UTF_8)
                .map { it.substringBefore('#').trim().lowercase(Locale.ROOT) }
                .filter { it.matches(Regex("[0-9a-f]{64}")) }
                .toSet()
        } catch (_: Exception) {
            emptySet()
        }
    }

    private fun atomicReplace(target: File, contents: String) = synchronized(databaseLock) {
        val parent = target.parentFile ?: error("Veri tabanı klasörü bulunamadı.")
        if (!parent.exists() && !parent.mkdirs()) error("Veri tabanı klasörü oluşturulamadı.")
        val temp = File(parent, target.name + ".tmp")
        val backup = File(parent, target.name + ".bak")
        temp.writeText(contents, Charsets.UTF_8)
        if (backup.exists()) backup.delete()
        val hadOldFile = target.exists()
        if (hadOldFile && !target.renameTo(backup)) {
            temp.delete()
            error("Önceki veri tabanı güvenli biçimde yedeklenemedi.")
        }
        if (!temp.renameTo(target)) {
            temp.delete()
            if (hadOldFile) backup.renameTo(target)
            error("Yeni veri tabanı kaydedilemedi; eski liste geri yüklendi.")
        }
        backup.delete()
    }

    private fun formatUtc(millis: Long): String =
        SimpleDateFormat("yyyy-MM-dd'T'HH:mm:ss'Z'", Locale.US).apply {
            timeZone = TimeZone.getTimeZone("UTC")
        }.format(Date(millis))
}

data class FolderScanSummary(
    val filesSeen: Int,
    val filesHashed: Int,
    val hashMatches: Int,
    val suspiciousNames: Int,
    val tooLarge: Int,
    val readErrors: Int,
    val bytesRead: Long,
    val reachedLimit: Boolean,
    val reachedByteLimit: Boolean,
    val findings: List<String>
) {
    fun toReport(): String = buildString {
        appendLine("Klasör taraması tamamlandı")
        appendLine("İncelenen dosya: $filesSeen")
        appendLine("SHA-256 hesaplanan: $filesHashed")
        appendLine("Yerel tehdit listesi eşleşmesi: $hashMatches")
        appendLine("İncelenmesi önerilen uzantı: $suspiciousNames")
        appendLine("Boyut sınırını aştığı için atlanan: $tooLarge")
        appendLine("Okuma hatası: $readErrors")
        appendLine("Okunan toplam veri: ${bytesRead / (1024 * 1024)} MB")
        if (reachedLimit) appendLine("UYARI: Dosya/klasör öğesi veya derinlik sınırına ulaşıldı; klasörün tamamı taranmadı.")
        if (reachedByteLimit) appendLine("UYARI: Toplam veri bütçesine ulaşıldı; kalan dosyalar taranmadı.")
        if (findings.isNotEmpty()) {
            appendLine("BULGULAR")
            findings.forEach { appendLine(it) }
        }
        appendLine("Not: Uzantı tek başına zararlılık kanıtı değildir. Yerel liste eşleşmesi de dosyanın bağlamı incelenmeden kesin hüküm sayılmaz.")
    }
}

/** SAF-based scanner. Limits are enforced globally across all subfolders. */
object SafFolderScanner {
    private const val MAX_FILES = 10_000
    // Also cap directories and other provider entries so a tree containing millions of empty
    // directories cannot consume unbounded time while staying below the file-count limit.
    private const val MAX_ENTRIES = 50_000
    private const val MAX_DEPTH = 20
    // Stream files in small buffers; allow larger files without loading them into memory.
    private const val MAX_BYTES_PER_FILE = 512L * 1024L * 1024L
    // 4 GiB per manual scan; file-count, entry-count and depth limits still bound the work.
    private const val MAX_TOTAL_BYTES = 4L * 1024L * 1024L * 1024L
    private const val MAX_REPORTED_FINDINGS = 100

    fun scan(
        resolver: ContentResolver,
        treeUri: Uri,
        knownBadHashes: Set<String>,
        maxFiles: Int = MAX_FILES,
        maxBytesPerFile: Long = MAX_BYTES_PER_FILE,
        maxTotalBytes: Long = MAX_TOTAL_BYTES,
        maxEntries: Int = MAX_ENTRIES
    ): FolderScanSummary {
        var filesSeen = 0
        var entriesVisited = 0
        var filesHashed = 0
        var hashMatches = 0
        var suspiciousNames = 0
        var tooLarge = 0
        var readErrors = 0
        var bytesRead = 0L
        var reachedLimit = false
        var reachedByteLimit = false
        val findings = mutableListOf<String>()
        val visitedDirectoryIds = HashSet<String>()

        fun addFinding(line: String) {
            if (findings.size < MAX_REPORTED_FINDINGS) findings.add(line)
        }

        fun walk(directoryId: String, depth: Int) {
            if (reachedLimit || reachedByteLimit) return
            if (depth > MAX_DEPTH) {
                reachedLimit = true
                addFinding("Klasör derinlik sınırı ($MAX_DEPTH) aşıldı; kalan bölüm taranmadı.")
                return
            }
            if (!visitedDirectoryIds.add(directoryId)) {
                readErrors++
                addFinding("Döngüsel/tekrarlanan klasör referansı atlandı.")
                return
            }
            val childrenUri = DocumentsContract.buildChildDocumentsUriUsingTree(treeUri, directoryId)
            val projection = arrayOf(
                DocumentsContract.Document.COLUMN_DOCUMENT_ID,
                DocumentsContract.Document.COLUMN_DISPLAY_NAME,
                DocumentsContract.Document.COLUMN_MIME_TYPE,
                DocumentsContract.Document.COLUMN_SIZE
            )
            resolver.query(childrenUri, projection, null, null, null)?.use { cursor ->
                val idColumn = cursor.getColumnIndexOrThrow(DocumentsContract.Document.COLUMN_DOCUMENT_ID)
                val nameColumn = cursor.getColumnIndexOrThrow(DocumentsContract.Document.COLUMN_DISPLAY_NAME)
                val mimeColumn = cursor.getColumnIndexOrThrow(DocumentsContract.Document.COLUMN_MIME_TYPE)
                val sizeColumn = cursor.getColumnIndex(DocumentsContract.Document.COLUMN_SIZE)
                while (cursor.moveToNext()) {
                    if (entriesVisited >= maxEntries) {
                        reachedLimit = true
                        addFinding("Dosya/klasör öğesi sınırına ($maxEntries) ulaşıldı.")
                        break
                    }
                    entriesVisited++
                    val id = cursor.getString(idColumn) ?: continue
                    // Provider-controlled names are truncated before entering reports/UI.
                    val name = (cursor.getString(nameColumn) ?: "(adsız)").take(180)
                    val mime = cursor.getString(mimeColumn) ?: ""
                    if (mime == DocumentsContract.Document.MIME_TYPE_DIR) {
                        walk(id, depth + 1)
                        if (reachedLimit || reachedByteLimit) break
                        continue
                    }
                    if (filesSeen >= maxFiles) {
                        reachedLimit = true
                        addFinding("Dosya sınırına ($maxFiles) ulaşıldı.")
                        break
                    }

                    filesSeen++
                    val documentUri = DocumentsContract.buildDocumentUriUsingTree(treeUri, id)
                    val lower = name.lowercase(Locale.ROOT)
                    val reviewExtension = listOf(".apk", ".apks", ".xapk", ".dex", ".jar", ".sh", ".js", ".exe", ".bat", ".ps1")
                        .any { lower.endsWith(it) }
                    if (reviewExtension) {
                        suspiciousNames++
                        addFinding("İNCELE: $name — uzantı nedeniyle işaretlendi; bu tek başına zararlı olduğu anlamına gelmez.")
                    }

                    val declaredSize = if (sizeColumn >= 0 && !cursor.isNull(sizeColumn)) cursor.getLong(sizeColumn) else -1L
                    if (declaredSize > maxBytesPerFile) {
                        tooLarge++
                        continue
                    }
                    val remainingBudget = maxTotalBytes - bytesRead
                    if (remainingBudget <= 0L || (declaredSize >= 0L && declaredSize > remainingBudget)) {
                        reachedByteLimit = true
                        break
                    }
                    val allowedBytes = minOf(maxBytesPerFile, remainingBudget)
                    try {
                        val digestResult = sha256Document(resolver, documentUri, allowedBytes)
                        if (digestResult != null) {
                            val (digest, fileBytes) = digestResult
                            bytesRead += fileBytes
                            filesHashed++
                            if (knownBadHashes.contains(digest)) {
                                hashMatches++
                                addFinding("TEHDİT LİSTESİ EŞLEŞMESİ: $name (SHA-256: $digest)")
                            }
                        } else if (allowedBytes < maxBytesPerFile) {
                            reachedByteLimit = true
                            break
                        } else {
                            tooLarge++
                        }
                    } catch (e: Exception) {
                        readErrors++
                        addFinding("OKUNAMADI: $name (${e.javaClass.simpleName})")
                    }
                }
            } ?: run {
                readErrors++
                addFinding("Klasör içeriği okunamadı (derinlik: $depth).")
            }
        }

        try {
            val rootId = DocumentsContract.getTreeDocumentId(treeUri)
            walk(rootId, 0)
        } catch (e: Exception) {
            readErrors++
            addFinding("Tarama hatası: ${e.message ?: e.javaClass.simpleName}")
        }

        return FolderScanSummary(
            filesSeen, filesHashed, hashMatches, suspiciousNames,
            tooLarge, readErrors, bytesRead, reachedLimit, reachedByteLimit, findings
        )
    }

    private fun sha256Document(resolver: ContentResolver, uri: Uri, maxBytes: Long): Pair<String, Long>? {
        val digest = MessageDigest.getInstance("SHA-256")
        var total = 0L
        resolver.openInputStream(uri)?.use { input ->
            val buffer = ByteArray(16 * 1024)
            while (true) {
                val read = input.read(buffer)
                if (read < 0) break
                total += read
                if (total > maxBytes) return null
                digest.update(buffer, 0, read)
            }
        } ?: throw IllegalStateException("Dosya akışı açılamadı")
        val hash = digest.digest().joinToString("") { "%02x".format(it) }
        return hash to total
    }
}

fun sha256File(file: File): String {
    val digest = MessageDigest.getInstance("SHA-256")
    file.inputStream().use { input ->
        val buffer = ByteArray(16 * 1024)
        while (true) {
            val read = input.read(buffer)
            if (read < 0) break
            digest.update(buffer, 0, read)
        }
    }
    return digest.digest().joinToString("") { "%02x".format(it) }
}
