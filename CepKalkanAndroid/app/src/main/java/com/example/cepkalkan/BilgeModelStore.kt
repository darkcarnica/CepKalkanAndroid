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
import java.util.Properties
import java.util.concurrent.ExecutorService
import java.util.concurrent.Executors
import java.util.concurrent.Future

/**
 * Optional model file store. Downloads only after explicit user approval,
 * verifies the Hugging Face LFS SHA-256 before activation, and keeps the model
 * in Çeri's private app directory.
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

    @Volatile
    private var activeConnection: HttpURLConnection? = null

    private data class RemoteModel(
        val commit: String,
        val sha256: String,
        val size: Long
    )

    fun modelFile(context: Context): File =
        File(File(context.filesDir, "bilge-models"), MODEL_FILE)

    fun modelExists(context: Context): Boolean {
        val file = modelFile(context)
        if (!file.isFile || file.length() < MIN_MODEL_BYTES || !hasGgufHeader(file)) return false
        val verified = readMetadata(verifiedMetadataFile(file)) ?: return false
        return verified.size == file.length()
    }

    fun hasEnoughFreeDisk(context: Context): Boolean {
        val stats = StatFs(context.filesDir.absolutePath)
        return stats.availableBytes >= MIN_FREE_DISK_BYTES
    }

    /**
     * Re-hash the full model immediately before native loading. The fast
     * modelExists() check is suitable for UI rendering only; it is not a
     * substitute for verifying the bytes that will be mapped into memory.
     */
    fun verifyModelIntegrity(file: File): Boolean {
        val expected = readMetadata(verifiedMetadataFile(file)) ?: return false
        if (!file.isFile || file.length() != expected.size || !hasGgufHeader(file)) return false
        return runCatching { sha256(file) == expected.sha256 }.getOrDefault(false)
    }

    fun invalidateModelVerification(file: File) {
        verifiedMetadataFile(file).delete()
    }

    fun cancelDownload() {
        activeConnection?.disconnect()
    }

    private fun ensureDownloadActive() {
        if (Thread.currentThread().isInterrupted) {
            throw InterruptedException("Bilge indirmesi kullanıcı tarafından durduruldu.")
        }
    }

    fun download(
        context: Context,
        onProgress: (downloadedBytes: Long, totalBytes: Long) -> Unit,
        onComplete: (Result<File>) -> Unit
    ): Future<*> {
        val destination = modelFile(context)
        val directory = destination.parentFile
            ?: throw IllegalStateException("Bilge model klasörü kullanılamıyor.")
        if (!directory.exists() && !directory.mkdirs()) {
            throw IllegalStateException("Bilge model klasörü oluşturulamadı.")
        }
        return executor.submit {
            val result = try {
                downloadResumable(destination, onProgress)
                Result.success(destination)
            } catch (error: Exception) {
                Result.failure(error)
            }
            onComplete(result)
        }
    }

    private fun downloadResumable(
        destination: File,
        onProgress: (downloadedBytes: Long, totalBytes: Long) -> Unit
    ) {
        ensureDownloadActive()
        val remote = resolveRemoteModel()
        ensureDownloadActive()
        val partial = File(destination.parentFile, destination.name + ".part")
        val partialMetadata = File(destination.parentFile, destination.name + ".part.properties")

        // Never append bytes from a previous model revision to a newer revision.
        if (!partial.isFile || readMetadata(partialMetadata) != remote) {
            partial.delete()
            partialMetadata.delete()
            writeMetadataAtomically(partialMetadata, remote)
        }
        downloadPinnedRevision(destination, partial, partialMetadata, remote, onProgress, restarted = false)
    }

    /**
     * Hugging Face exposes the LFS SHA-256, exact size and immutable repository
     * commit on the resolver response. Pin the subsequent download to that commit.
     */
    private fun resolveRemoteModel(): RemoteModel {
        ensureDownloadActive()
        val connection = URL(MODEL_URL).openConnection() as HttpURLConnection
        activeConnection = connection
        try {
            ensureDownloadActive()
            connection.instanceFollowRedirects = false
            connection.connectTimeout = 20_000
            connection.readTimeout = 20_000
            // Hugging Face's Hub client uses HEAD for file metadata; this avoids
            // transferring even a single model byte during the integrity preflight.
            connection.requestMethod = "HEAD"
            connection.setRequestProperty("User-Agent", "Ceri-Android")

            ensureDownloadActive()
            val response = connection.responseCode
            ensureDownloadActive()
            if (response !in 200..399) {
                throw IllegalStateException("Hugging Face model bilgisi HTTP $response yanıtı verdi.")
            }

            val sha = connection.getHeaderField("X-Linked-Etag")
                ?.trim()?.trim('"')?.removePrefix("sha256:")?.lowercase()
            val size = connection.getHeaderField("X-Linked-Size")?.toLongOrNull()
            val commit = connection.getHeaderField("X-Repo-Commit")?.lowercase()

            require(sha != null && SHA256_PATTERN.matches(sha)) {
                "Hugging Face güvenilir SHA-256 model özeti sağlamadı; indirme güvenlik için durduruldu."
            }
            require(size != null && size >= MIN_MODEL_BYTES) {
                "Hugging Face model boyutu doğrulanamadı veya beklenenden küçük."
            }
            require(commit != null && COMMIT_PATTERN.matches(commit)) {
                "Hugging Face değişmez model sürüm kimliği sağlamadı; indirme güvenlik için durduruldu."
            }
            return RemoteModel(commit, sha, size)
        } finally {
            connection.disconnect()
            if (activeConnection === connection) activeConnection = null
        }
    }

    private fun downloadPinnedRevision(
        destination: File,
        partial: File,
        partialMetadata: File,
        remote: RemoteModel,
        onProgress: (downloadedBytes: Long, totalBytes: Long) -> Unit,
        restarted: Boolean
    ) {
        val existing = partial.takeIf { it.isFile }?.length() ?: 0L
        if (existing > remote.size) {
            partial.delete()
            throw IllegalStateException("Kısmi model dosyasının boyutu beklenen sürümle uyuşmuyor.")
        }

        ensureDownloadActive()
        val pinnedUrl = MODEL_URL.replace("/resolve/main/", "/resolve/${remote.commit}/")
        val connection = URL(pinnedUrl).openConnection() as HttpURLConnection
        activeConnection = connection
        try {
            ensureDownloadActive()
            connection.instanceFollowRedirects = true
            connection.connectTimeout = 20_000
            connection.readTimeout = 45_000
            connection.requestMethod = "GET"
            connection.setRequestProperty("User-Agent", "Ceri-Android")
            if (existing > 0L) connection.setRequestProperty("Range", "bytes=$existing-")

            ensureDownloadActive()
            val response = connection.responseCode
            ensureDownloadActive()
            if (response == 416 && existing > 0L && !restarted) {
                connection.disconnect()
                if (activeConnection === connection) activeConnection = null
                partial.delete()
                downloadPinnedRevision(
                    destination, partial, partialMetadata, remote, onProgress, restarted = true
                )
                return
            }
            if (response != HttpURLConnection.HTTP_OK &&
                response != HttpURLConnection.HTTP_PARTIAL
            ) {
                throw IllegalStateException("Bilge indirme sunucusu HTTP $response yanıtı verdi.")
            }

            val append = response == HttpURLConnection.HTTP_PARTIAL && existing > 0L
            if (response == HttpURLConnection.HTTP_PARTIAL && existing == 0L) {
                throw IllegalStateException("Sunucu beklenmeyen kısmi model yanıtı verdi.")
            }
            if (!append && existing > 0L) partial.delete()
            val startingBytes = if (append) existing else 0L

            if (append) {
                val contentRange = connection.getHeaderField("Content-Range").orEmpty()
                require(contentRange.startsWith("bytes $existing-")) {
                    "İndirme devam aralığı sunucudan doğrulanamadı."
                }
            }

            ensureDownloadActive()
            FileOutputStream(partial, append).use { fileOutput ->
                BufferedInputStream(connection.inputStream).use { input ->
                    BufferedOutputStream(fileOutput).use { output ->
                        val buffer = ByteArray(256 * 1024)
                        var downloaded = startingBytes
                        var lastReported = startingBytes
                        while (true) {
                            if (Thread.currentThread().isInterrupted) {
                                throw InterruptedException("Bilge indirmesi kullanıcı tarafından durduruldu.")
                            }
                            val count = input.read(buffer)
                            if (count < 0) break
                            if (count == 0) continue
                            output.write(buffer, 0, count)
                            downloaded += count
                            if (downloaded - lastReported >= 2L * 1024L * 1024L) {
                                onProgress(downloaded, remote.size)
                                lastReported = downloaded
                            }
                        }
                        output.flush()
                        fileOutput.fd.sync()
                        onProgress(downloaded, remote.size)
                    }
                }
            }

            require(partial.length() == remote.size) {
                "İndirilen modelin boyutu doğrulanamadı; kısmi dosya korunuyor ve devam ettirilebilir."
            }
            require(hasGgufHeader(partial)) {
                "İndirilen dosya geçerli GGUF başlığı taşımıyor."
            }
            val actualSha = sha256(partial)
            if (actualSha != remote.sha256) {
                partial.delete()
                partialMetadata.delete()
                throw SecurityException(
                    "Bilge model SHA-256 doğrulaması başarısız. Dosya etkinleştirilmedi."
                )
            }

            activateVerifiedModel(destination, partial, partialMetadata, remote)
        } finally {
            connection.disconnect()
            if (activeConnection === connection) activeConnection = null
        }
    }

    private fun activateVerifiedModel(
        destination: File,
        partial: File,
        partialMetadata: File,
        remote: RemoteModel
    ) {
        val verified = verifiedMetadataFile(destination)
        val temporaryVerified = File(destination.parentFile, destination.name + ".verified.tmp")
        writeMetadataAtomically(temporaryVerified, remote)

        val backup = File(destination.parentFile, destination.name + ".previous")
        val verifiedBackup = File(destination.parentFile, destination.name + ".verified.previous")
        backup.delete()
        verifiedBackup.delete()

        val hadDestination = destination.exists()
        val hadVerified = verified.exists()
        if (hadDestination && !destination.renameTo(backup)) {
            temporaryVerified.delete()
            throw IllegalStateException("Önceki Bilge modeli güvenli biçimde yedeklenemedi.")
        }
        if (hadVerified && !verified.renameTo(verifiedBackup)) {
            if (hadDestination) backup.renameTo(destination)
            temporaryVerified.delete()
            throw IllegalStateException("Önceki Bilge doğrulama kaydı yedeklenemedi.")
        }

        if (!partial.renameTo(destination)) {
            if (hadDestination) backup.renameTo(destination)
            if (hadVerified) verifiedBackup.renameTo(verified)
            temporaryVerified.delete()
            throw IllegalStateException("Doğrulanmış Bilge modeli etkin konuma taşınamadı.")
        }
        if (!temporaryVerified.renameTo(verified)) {
            destination.delete()
            if (hadDestination) backup.renameTo(destination)
            if (hadVerified) verifiedBackup.renameTo(verified)
            throw IllegalStateException("Bilge model doğrulama kaydı etkinleştirilemedi.")
        }

        backup.delete()
        verifiedBackup.delete()
        partialMetadata.delete()
    }

    private fun verifiedMetadataFile(model: File): File =
        File(model.parentFile, model.name + ".verified")

    private fun readMetadata(file: File): RemoteModel? = runCatching {
        if (!file.isFile || file.length() > 4096L) return null
        val properties = Properties()
        file.inputStream().use { input -> properties.load(input) }
        val commit = properties.getProperty("commit")?.lowercase() ?: return null
        val sha = properties.getProperty("sha256")?.lowercase() ?: return null
        val size = properties.getProperty("size")?.toLongOrNull() ?: return null
        if (!COMMIT_PATTERN.matches(commit) || !SHA256_PATTERN.matches(sha) || size < MIN_MODEL_BYTES) {
            return null
        }
        RemoteModel(commit, sha, size)
    }.getOrNull()

    private fun writeMetadataAtomically(file: File, remote: RemoteModel) {
        val temp = File(file.parentFile, file.name + ".tmp")
        val properties = Properties().apply {
            setProperty("commit", remote.commit)
            setProperty("sha256", remote.sha256)
            setProperty("size", remote.size.toString())
        }
        FileOutputStream(temp).use { output ->
            properties.store(output, "Verified Hugging Face model metadata")
            output.fd.sync()
        }
        if (file.exists() && !file.delete()) {
            temp.delete()
            throw IllegalStateException("Model doğrulama kaydı güncellenemedi.")
        }
        if (!temp.renameTo(file)) {
            temp.delete()
            throw IllegalStateException("Model doğrulama kaydı etkinleştirilemedi.")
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

    private fun sha256(file: File): String {
        val digest = MessageDigest.getInstance("SHA-256")
        file.inputStream().buffered(256 * 1024).use { input ->
            val buffer = ByteArray(256 * 1024)
            while (true) {
                if (Thread.currentThread().isInterrupted) {
                    throw InterruptedException("SHA-256 doğrulaması kullanıcı tarafından durduruldu.")
                }
                val count = input.read(buffer)
                if (count < 0) break
                if (count > 0) digest.update(buffer, 0, count)
            }
        }
        return digest.digest().joinToString("") { "%02x".format(it) }
    }

    private val SHA256_PATTERN = Regex("[0-9a-f]{64}")
    private val COMMIT_PATTERN = Regex("[0-9a-f]{40}")
}
