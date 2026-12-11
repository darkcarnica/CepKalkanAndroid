package com.example.cepkalkan

import android.content.ContentResolver
import android.net.Uri
import android.provider.DocumentsContract
import java.io.File
import java.security.MessageDigest
import java.util.Locale

/** Local SHA-256 deny-list. Empty by default: no unknown/third-party reputation service is contacted. */
object ThreatHashStore {
    private const val MAX_DATABASE_BYTES = 1_048_576L

    fun file(filesDir: File): File = File(filesDir, "threat-hashes.txt")

    fun load(filesDir: File): Set<String> {
        val db = file(filesDir)
        if (!db.isFile || db.length() > MAX_DATABASE_BYTES) return emptySet()
        return try {
            db.readLines(Charsets.UTF_8)
                .map { it.substringBefore('#').trim().lowercase(Locale.ROOT) }
                .filter { it.matches(Regex("[0-9a-f]{64}")) }
                .toSet()
        } catch (_: Exception) {
            emptySet()
        }
    }

    fun replace(filesDir: File, text: String): Int {
        require(text.toByteArray(Charsets.UTF_8).size <= MAX_DATABASE_BYTES) {
            "İmza listesi en fazla 1 MB olabilir."
        }
        val hashes = text.lineSequence()
            .map { it.substringBefore('#').trim().lowercase(Locale.ROOT) }
            .filter { it.isNotEmpty() }
            .toList()
        val invalid = hashes.filterNot { it.matches(Regex("[0-9a-f]{64}")) }
        require(invalid.isEmpty()) { "Geçersiz SHA-256 satırı var: ${invalid.firstOrNull() ?: "bilinmiyor"}" }
        require(hashes.isNotEmpty()) { "Listede geçerli SHA-256 kaydı bulunamadı." }

        val target = file(filesDir)
        val temp = File(filesDir, "threat-hashes.tmp")
        val backup = File(filesDir, "threat-hashes.bak")
        temp.writeText(hashes.distinct().joinToString("\n", postfix = "\n"), Charsets.UTF_8)
        if (backup.exists()) backup.delete()
        val hadOldFile = target.exists()
        if (hadOldFile && !target.renameTo(backup)) {
            temp.delete()
            error("Eski imza listesi güvenli biçimde yedeklenemedi.")
        }
        if (!temp.renameTo(target)) {
            temp.delete()
            if (hadOldFile) backup.renameTo(target)
            error("Yeni imza listesi kaydedilemedi; önceki liste geri alındı.")
        }
        backup.delete()
        return hashes.distinct().size
    }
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
