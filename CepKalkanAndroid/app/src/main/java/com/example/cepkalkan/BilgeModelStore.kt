package com.example.cepkalkan

import android.content.Context
import android.os.StatFs
import java.io.BufferedInputStream
import java.io.BufferedOutputStream
import java.io.File
import java.io.FileOutputStream
import java.net.HttpURLConnection
import java.net.URL
import java.security.MessageDigest
import java.util.concurrent.ExecutorService
import java.util.concurrent.Executors
import java.util.concurrent.Future

/**
 * Optional model file store. The GGUF is downloaded only after explicit user approval
 * and remains inside Çeri's private app directory (no shared-storage permission).
 */
internal object BilgeModelStore {
    const val ATTRIBUTION = "Built with Bilge — Bilge ile geliştirilmiştir · bilge.gov.tr/license"
    const val SOURCE_NOTICE =
        "TÜBİTAK BİLGEM Bilge-Embedding-1B modelinden türetilmiş, risorc tarafından hazırlanmış resmî olmayan topluluk Q4_K_M nicemlemesidir. TÜBİTAK tarafından oluşturulmamış, test edilmemiş veya onaylanmamıştır."
    private const val MODEL_FILE = "risorc-Bilge-embedding-1B-Q4_K_M.gguf"
    private const val MODEL_URL =
        "https://huggingface.co/risorc/risorc-Bilge-embedding-1B-GGUF/resolve/main/risorc-Bilge-embedding-1B-Q4_K_M.gguf?download=true"
    private const val MIN_MODEL_BYTES = 800_000_000L
    private const val MIN_FREE_DISK_BYTES = 1_200_000_000L
    private val executor: ExecutorService = Executors.newSingleThreadExecutor()

    fun modelFile(context: Context): File =
        File(File(context.filesDir, "bilge-models"), MODEL_FILE)

    fun modelExists(context: Context): Boolean {
        val file = modelFile(context)
        return file.isFile && file.length() >= MIN_MODEL_BYTES && hasGgufHeader(file)
    }

    fun hasEnoughFreeDisk(context: Context): Boolean {
        val stats = StatFs(context.filesDir.absolutePath)
        return stats.availableBytes >= MIN_FREE_DISK_BYTES
    }

    fun download(
        context: Context,
        onProgress: (downloadedBytes: Long, totalBytes: Long) -> Unit,
        onComplete: (Result<File>) -> Unit
    ): Future<*> {
        val destination = modelFile(context)
        val directory = destination.parentFile ?: throw IllegalStateException("Bilge model folder is unavailable")
        if (!directory.exists() && !directory.mkdirs()) {
            throw IllegalStateException("Could not create Bilge model folder")
        }
        return executor.submit {
            try {
                downloadResumable(destination, onProgress)
                onComplete(Result.success(destination))
            } catch (error: Throwable) {
                onComplete(Result.failure(error))
            }
        }
    }

    private fun downloadResumable(
        destination: File,
        onProgress: (downloadedBytes: Long, totalBytes: Long) -> Unit
    ) {
        val partial = File(destination.parentFile, destination.name + ".part")
        var existing = partial.takeIf { it.isFile }?.length() ?: 0L

        if (existing > MIN_MODEL_BYTES) {
            partial.delete()
            existing = 0L
        }

        var connection: HttpURLConnection? = null
        try {
            connection = (URL(MODEL_URL).openConnection() as HttpURLConnection).apply {
                instanceFollowRedirects = true
                connectTimeout = 20_000
                readTimeout = 45_000
                requestMethod = "GET"
                setRequestProperty("User-Agent", "Ceri-Android")
                if (existing > 0) setRequestProperty("Range", "bytes=$existing-")
            }
            val response = connection.responseCode
            if (response == 416 && existing > 0) {
                partial.delete()
                connection.disconnect()
                downloadResumable(destination, onProgress)
                return
            }
            if (response != HttpURLConnection.HTTP_OK && response != HttpURLConnection.HTTP_PARTIAL) {
                throw IllegalStateException("Bilge indirme sunucusu HTTP $response yanıtı verdi")
            }

            val append = response == HttpURLConnection.HTTP_PARTIAL && existing > 0
            if (!append && existing > 0) {
                partial.delete()
                existing = 0L
            }

            val contentLength = connection.contentLengthLong.coerceAtLeast(0L)
            val total = if (append) {
                val contentRange = connection.getHeaderField("Content-Range")
                val rangeTotal = contentRange?.substringAfterLast('/')?.toLongOrNull() ?: 0L
                if (rangeTotal > 0) rangeTotal else existing + contentLength
            } else {
                contentLength
            }

            BufferedInputStream(connection.inputStream).use { input ->
                BufferedOutputStream(FileOutputStream(partial, append)).use { output ->
                    val buffer = ByteArray(256 * 1024)
                    var downloaded = if (append) existing else 0L
                    var lastReported = 0L
                    while (true) {
                        if (Thread.currentThread().isInterrupted) {
                            throw InterruptedException("Bilge indirmesi kullanıcı tarafından durduruldu")
                        }
                        val count = input.read(buffer)
                        if (count < 0) break
                        output.write(buffer, 0, count)
                        downloaded += count
                        if (downloaded - lastReported >= 2L * 1024L * 1024L) {
                            onProgress(downloaded, total)
                            lastReported = downloaded
                        }
                    }
                    output.flush()
                    onProgress(downloaded, total)
                }
            }

            if (partial.length() < MIN_MODEL_BYTES ||
                (total > 0L && partial.length() != total) ||
                !hasGgufHeader(partial)
            ) {
                throw IllegalStateException("İndirilen Bilge model dosyası eksik veya GGUF biçiminde değil")
            }
            if (destination.exists() && !destination.delete()) {
                throw IllegalStateException("Eski Bilge model dosyası değiştirilemedi")
            }
            if (!partial.renameTo(destination)) {
                throw IllegalStateException("Bilge model dosyası son konumuna taşınamadı")
            }
            writeLocalSha256(destination)
        } finally {
            connection?.disconnect()
        }
    }

    private fun hasGgufHeader(file: File): Boolean =
        runCatching {
            file.inputStream().use { input ->
                val header = ByteArray(4)
                input.read(header) == 4 &&
                    header[0] == 'G'.code.toByte() &&
                    header[1] == 'G'.code.toByte() &&
                    header[2] == 'U'.code.toByte() &&
                    header[3] == 'F'.code.toByte()
            }
        }.getOrDefault(false)

    private fun writeLocalSha256(file: File) {
        val digest = MessageDigest.getInstance("SHA-256")
        file.inputStream().buffered(256 * 1024).use { input ->
            val buffer = ByteArray(256 * 1024)
            while (true) {
                val count = input.read(buffer)
                if (count < 0) break
                digest.update(buffer, 0, count)
            }
        }
        val hex = digest.digest().joinToString("") { "%02x".format(it) }
        File(file.parentFile, file.name + ".sha256").writeText("$hex  ${file.name}\n")
    }
}
