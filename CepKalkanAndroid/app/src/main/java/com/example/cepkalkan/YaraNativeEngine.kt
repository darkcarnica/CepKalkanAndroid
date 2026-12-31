package com.example.cepkalkan

import android.content.Context
import android.content.pm.PackageInfo
import android.content.pm.PackageManager
import android.os.Build
import android.os.StatFs
import android.util.Base64
import com.github.junrar.Archive as RarArchive
import org.apache.commons.compress.archivers.sevenz.SevenZFile
import org.json.JSONObject
import org.revengi.abhi.yarax.Compiler
import org.revengi.abhi.yarax.Rules
import org.revengi.abhi.yarax.Scanner
import java.io.File
import java.io.FileInputStream
import java.io.FileOutputStream
import java.io.FilterOutputStream
import java.io.IOException
import java.io.OutputStream
import java.security.MessageDigest
import java.util.concurrent.ConcurrentHashMap
import java.util.concurrent.locks.ReentrantReadWriteLock
import java.util.zip.ZipEntry
import java.util.zip.ZipFile

internal data class YaraRuleMatch(
    val ruleName: String,
    val severity: String,
    val sourceName: String? = null
)

internal data class YaraEmbeddedHashMatch(val entryName: String, val sha256: String)

internal data class YaraScanProgress(val scannedEntries: Int, val processedBytes: Long)

internal data class YaraScanResult(
    val matches: List<YaraRuleMatch>,
    val error: String? = null,
    val skippedReason: String? = null,
    val coverageIncomplete: Boolean = false,
    val knownHashMatches: List<YaraEmbeddedHashMatch> = emptyList(),
    val cacheablePartial: Boolean = false,
    val archiveEntriesScanned: Int = 0,
    val contentBytesProcessed: Long = 0L
)

/**
 * In-process YARA-X engine. The native library is loaded by the JNI wrapper.
 * Rules are compiled once and each scanner worker gets an independent native scanner.
 */
internal object YaraNativeEngine {
    // Pinned native wrapper plus the Android Pulley backend and enabled YARA-X modules.
    // Change this identity whenever native modules, features, or wrapper behavior changes.
    internal const val CACHE_ENGINE_VERSION =
        "RevEngiSquad/yarax_android@b666fbc15ff67fba1ceaf5deb68d071b44a1cbfe+pulley+dex-module/streaming-archives-v4-cache-coverage-v1"

    // Leave the native scanner timeout unset. In the pinned YARA-X JNI implementation,
    // setTimeout(0) installs a zero-second deadline and immediately returns Timeout.
    // The native scanner's default is used instead of an application-imposed per-file limit.
    internal val SCAN_TIMEOUT_SECONDS: Int? = null
    // Stream every readable archive entry; a generous expanded-size ceiling protects
    // the device from ZIP bombs. Hitting it marks coverage incomplete, never clean.
    private const val MAX_ARCHIVE_EXPANDED_BYTES = 4L * 1024L * 1024L * 1024L
    private const val MAX_ARCHIVE_DEPTH = 4
    // The harmless self-test sample is encoded to avoid self-triggering bundled YARA rules.
    internal const val SELF_TEST_PAYLOAD_BASE64 = "RUlDQVItU1RBTkRBUkQtQU5USVZJUlVTLVRFU1QtRklMRQphbmRyb2lkLnBlcm1pc3Npb24uU0VORF9TTVMKYW5kcm9pZC5wZXJtaXNzaW9uLlJFQURfU01TCmFuZHJvaWQucGVybWlzc2lvbi5SRUNFSVZFX0JPT1RfQ09NUExFVEVECmFuZHJvaWQucGVybWlzc2lvbi5TWVNURU1fQUxFUlRfV0lORE9XCmFuZHJvaWQucGVybWlzc2lvbi5CSU5EX0FDQ0VTU0lCSUxJVFlfU0VSVklDRQphbmRyb2lkLnBlcm1pc3Npb24uR0VUX0FDQ09VTlRTCm9uQWNjZXNzaWJpbGl0eUV2ZW50CmphdmEvbGFuZy9SdW50aW1lOy0+ZXhlYwpqYXZhL2xhbmcvUHJvY2Vzc0J1aWxkZXIKZGFsdmlrL3N5c3RlbS9EZXhDbGFzc0xvYWRlcgphbmRyb2lkLnBlcm1pc3Npb24uUkVRVUVTVF9JTlNUQUxMX1BBQ0tBR0VTCmFuZHJvaWQuYXBwLlNlcnZpY2UKYW5kcm9pZC5wZXJtaXNzaW9uLkJJTkRfTk9USUZJQ0FUSU9OX0xJU1RFTkVSX1NFUlZJQ0UKYW5kcm9pZC5zZXJ2aWNlLm5vdGlmaWNhdGlvbi5Ob3RpZmljYXRpb25MaXN0ZW5lclNlcnZpY2UKYW5kcm9pZC5jb250ZW50LkNsaXBib2FyZE1hbmFnZXIKYW5kcm9pZC5hcHAuYWN0aW9uLkRFVklDRV9BRE1JTl9FTkFCTEVECmphdmEvbmV0L0h0dHBVUkxDb25uZWN0aW9uCmphdmEvbmV0L1NvY2tldApqYXZheC9jcnlwdG8vQ2lwaGVyCkFFUy9HQ00vTm9QYWRkaW5nCkNoYUNoYTIwLVBvbHkxMzA1CmFuZHJvaWQucGVybWlzc2lvbi5NQU5BR0VfRVhURVJOQUxfU1RPUkFHRQpqYXZhL2lvL0ZpbGU7LT5kZWxldGUKamF2YS9pby9GaWxlOy0+cmVuYW1lVG8KYW5kcm9pZC5pbnRlbnQuY2F0ZWdvcnkuTEFVTkNIRVIKYW5kcm9pZC5pbnRlbnQuYWN0aW9uLk1BSU4Kc2V0Q29tcG9uZW50RW5hYmxlZFNldHRpbmcKYW5kcm9pZC53ZWJraXQuV2ViVmlldwpzZXRKYXZhU2NyaXB0RW5hYmxlZAphZGRKYXZhc2NyaXB0SW50ZXJmYWNlCmFuZHJvaWQvY29udGVudC9wbS9QYWNrYWdlSW5zdGFsbGVyCmFuZHJvaWQucGVybWlzc2lvbi5SRUFEX0NPTlRBQ1RTCmFuZHJvaWQucGVybWlzc2lvbi5JTlRFUk5FVApFTkQtU0VMRi1URVNU"
    private val archiveExtensions = setOf("apk", "apks", "xapk", "jar", "zip", "aar", "aab", "rar", "7z")
    // Static media, fonts and compiled Android resources create heavy YARA work
    // but are low-priority in QUICK scans on 2-3 GiB / four-core devices.
    // DEEP scans still inspect every entry; QUICK omissions are never clean.
    private val quickLowPriorityArchiveExtensions = setOf(
        "png", "jpg", "jpeg", "webp", "gif", "bmp", "ico", "avif", "heic", "heif",
        "mp3", "m4a", "aac", "ogg", "opus", "wav", "flac", "mid", "midi",
        "mp4", "m4v", "mkv", "avi", "webm", "mov", "3gp", "mpeg", "mpg",
        "ttf", "otf", "woff", "woff2", "arsc"
    )
    private val unsupportedArchiveExtensions = setOf("tar", "gz", "tgz", "xz", "bz2")
    private val candidateExtensions = setOf(
        "apk", "apks", "xapk", "aab", "aar", "dex", "jar", "so", "elf", "exe", "dll",
        "bin", "sh", "js", "vbs", "ps1", "hta", "msi", "zip", "7z", "rar", "tar", "gz", "tgz", "xz", "bz2"
    )

    private val installedApkDigestCache = ConcurrentHashMap<String, String>()

    @Volatile private var compiledRules: Rules? = null
    @Volatile private var initializationError: String? = null
    private val compileLock = Any()
    // File scans share the read lock; importing rules takes the write lock so a
    // native Rules object is never closed while another thread's Scanner uses it.
    private val rulesLock = ReentrantReadWriteLock()
    private val scannerLocal = ThreadLocal<Scanner?>()
    private val scannerInstances = ConcurrentHashMap.newKeySet<Scanner>()

    /** Fingerprint the exact active rule sources; failure disables result-cache reuse. */
    internal fun ruleSetFingerprint(context: Context): String? = runCatching {
        val digest = MessageDigest.getInstance("SHA-256")
        digest.update(CACHE_ENGINE_VERSION.toByteArray(Charsets.UTF_8))
        digest.update(0.toByte())
        loadRuleSources(context).forEach { source ->
            val bytes = source.toByteArray(Charsets.UTF_8)
            digest.update(bytes.size.toString().toByteArray(Charsets.UTF_8))
            digest.update(0.toByte())
            digest.update(bytes)
            digest.update(0.toByte())
        }
        digest.digest().joinToString("") { "%02x".format(it.toInt() and 0xff) }
    }.getOrNull()

    fun isCandidate(file: File): Boolean =
        file.length() > 0L && file.extension.lowercase() in candidateExtensions

    /** File size alone never excludes a candidate from YARA-X scanning. */
    internal fun isWithinYaraSizeLimit(fileSizeBytes: Long, lowResourceMode: Boolean): Boolean =
        fileSizeBytes > 0L

    internal fun isWithinArchiveEntrySizeLimit(entrySizeBytes: Long): Boolean =
        entrySizeBytes < 0L || entrySizeBytes <= MAX_ARCHIVE_EXPANDED_BYTES

    /** Separates cached full scans from the intentionally partial low-resource QUICK archive policy. */
    internal fun cachePolicyContext(installedPackageName: String?, lowResourceQuickMode: Boolean): String {
        val archivePolicy = if (lowResourceQuickMode) {
            "low-resource-quick-static-filter-v1"
        } else {
            "full-archive-members-v1"
        }
        return "${installedPackageName.orEmpty()}|archive-policy:$archivePolicy"
    }

    internal fun isSupportedArchiveFormat(extension: String): Boolean =
        extension.lowercase() in archiveExtensions

    internal fun isExplicitlyUnsupportedArchiveFormat(extension: String): Boolean =
        extension.lowercase() in unsupportedArchiveExtensions

    /** Embedded member hashing is needed only when exact known-threat hash indicators exist. */
    internal fun shouldHashEmbeddedArchiveEntries(knownHashes: Set<String>): Boolean =
        knownHashes.isNotEmpty()

    internal fun shouldSkipYaraBySize(fileExtension: String, fileSizeBytes: Long, lowResourceMode: Boolean): Boolean =
        fileSizeBytes <= 0L

    fun initialize(context: Context): Boolean {
        if (compiledRules != null) return true
        synchronized(compileLock) {
            if (compiledRules != null) return true
            val writeLock = rulesLock.writeLock()
            writeLock.lock()
            var compiler: Compiler? = null
            try {
                if (compiledRules != null) return true
                val activeCompiler = Compiler()
                compiler = activeCompiler
                loadRuleSources(context).forEach { source ->
                    val error = activeCompiler.addSource(source)
                    require(error == null) { "YARA kuralı derlenemedi: $error" }
                }
                compiledRules = activeCompiler.build()
                initializationError = null
                closeAllScanners()
                return true
            } catch (error: Throwable) {
                initializationError = error.message ?: error.javaClass.simpleName
                return false
            } finally {
                runCatching { compiler?.close() }
                writeLock.unlock()
            }
        }
    }

    fun importRules(context: Context, source: String): Int {
        val bytes = source.toByteArray(Charsets.UTF_8)
        require(bytes.size in 1..1_048_576) { "YARA kural dosyası boş veya 1 MB sınırını aşıyor." }
        require(Regex("""(?m)^\s*rule\s+[A-Za-z_][A-Za-z0-9_]*""").containsMatchIn(source)) {
            "Dosyada geçerli YARA kural başlığı bulunamadı."
        }

        synchronized(compileLock) {
            val writeLock = rulesLock.writeLock()
            writeLock.lock()
            var validator: Compiler? = null
            var replacementRules: Rules? = null
            try {
                val directory = File(context.filesDir, "yara-rules")
                if (!directory.exists() && !directory.mkdirs()) error("YARA kural klasörü oluşturulamadı.")
                val custom = directory.listFiles()?.filter { it.isFile && it.extension.equals("yar", true) }.orEmpty()
                val digest = java.security.MessageDigest.getInstance("SHA-256").digest(bytes)
                    .joinToString("") { "%02x".format(it) }
                val target = File(directory, digest + ".yar")
                val alreadyStored = target.isFile

                // Compile the complete replacement before touching the saved
                // rule file or the currently active native rules. Re-importing
                // identical content must not add the same rule twice.
                val activeValidator = Compiler()
                validator = activeValidator
                loadRuleSources(context).forEach { current ->
                    val currentError = activeValidator.addSource(current)
                    require(currentError == null) { "Mevcut YARA kuralları geçersiz: $currentError" }
                }
                if (!alreadyStored) {
                    val newError = activeValidator.addSource(source)
                    require(newError == null) { "Yeni YARA kuralı geçersiz: $newError" }
                }
                replacementRules = activeValidator.build()

                if (!alreadyStored) {
                    require(custom.size < 32) { "En fazla 32 özel YARA dosyası saklanabilir." }
                    val temp = File(directory, digest + ".tmp")
                    temp.writeBytes(bytes)
                    if (!temp.renameTo(target)) {
                        temp.delete()
                        error("YARA kuralı kaydedilemedi.")
                    }
                }

                val previousRules = compiledRules
                closeAllScanners()
                compiledRules = replacementRules
                replacementRules = null // Ownership transferred to compiledRules.
                initializationError = null
                runCatching { previousRules?.close() }
                return directory.listFiles()?.count { it.isFile && it.extension.equals("yar", true) } ?: 0
            } finally {
                runCatching { replacementRules?.close() }
                runCatching { validator?.close() }
                writeLock.unlock()
            }
        }
    }

    private fun loadRuleSources(context: Context): List<String> {
        val sources = mutableListOf<String>()
        context.assets.open("yara/ceri-default.yar").bufferedReader(Charsets.UTF_8).use { sources += it.readText() }
        val directory = File(context.filesDir, "yara-rules")
        val files = directory.listFiles()?.filter { it.isFile && it.extension.equals("yar", true) }?.sortedBy { it.name }.orEmpty()
        require(files.size <= 32) { "Özel YARA dosyası sınırı aşıldı." }
        files.forEach { file ->
            require(file.length() in 1..1_048_576) { "YARA dosyası boyut sınırını aşıyor." }
            sources += file.readText(Charsets.UTF_8)
        }
        return sources
    }

    fun selfTest(context: Context): String {
        if (!initialize(context)) return "YARA-X başlatılamadı: " + (initializationError ?: "bilinmeyen hata")
        val testFile = File(context.cacheDir, "ceri-yara-engine-self-test.bin")
        return try {
            // Keep synthetic detection indicators encoded so the self-test does not
            // embed every YARA trigger as plaintext in the production DEX.
            testFile.writeBytes(Base64.decode(SELF_TEST_PAYLOAD_BASE64, Base64.DEFAULT))
            val result = scanFile(context, testFile)
            val markerFound = result.matches.any { it.ruleName == "Ceri_EICAR_Test_Signature" }
            val markerSeverityValid = result.matches.any {
                it.ruleName == "Ceri_EICAR_Test_Signature" && it.severity.equals("test", ignoreCase = true)
            }
            val requiredRules = setOf(
                "Ceri_Android_SMS_Overlay_Accessibility_Combination",
                "Ceri_Android_Dynamic_Dex_Install_Combination",
                "Ceri_Android_Credential_Overlay_Accessibility_Combination",
                "Ceri_Android_Boot_Persistence_Sms_Combination",
                "Ceri_Android_Install_Accessibility_DynamicCode_Combination",
                "Ceri_Android_Native_Execution_SensitiveCapability_Combination",
                "Ceri_Android_NotificationListener_SMS_Combination",
                "Ceri_Android_Accessibility_Clipboard_Overlay_Combination",
                "Ceri_Android_Boot_DeviceAdmin_SMS_Combination",
                "Ceri_Android_DynamicCode_Network_Combination",
                "Ceri_Android_FileEncryption_Ransomware_Review",
                "Ceri_Android_NativeShell_SensitiveCapability_Combination",
                "Ceri_Android_HiddenLauncher_BootPersistence_Combination",
                "Ceri_Android_WebViewCredential_Overlay_Combination",
                "Ceri_Android_Sideload_DynamicDex_Combination",
                "Ceri_Android_Contacts_SMS_Network_Combination"
            )
            val matchedRules = result.matches.map { it.ruleName }.toSet()
            val missingRules = requiredRules - matchedRules
            val nonReviewRules = result.matches.filter {
                it.ruleName in requiredRules && !it.severity.equals("review", ignoreCase = true)
            }
            if (markerFound && markerSeverityValid && missingRules.isEmpty() && nonReviewRules.isEmpty()) {
                "YARA-X motoru çalışıyor. Zararsız test örneğinde ${requiredRules.size} Android yetenek-korelasyon kuralının tamamı review seviyesinde doğrulandı. Bu test gerçek zararlı yazılım tespit başarısını ölçmez."
            } else {
                "YARA-X testi tamamlandı ancak kuralların sonucu beklenen politikaya uymadı. EICAR test=" +
                    markerFound + ", eksik kurallar=" + missingRules.joinToString() +
                    ", EICAR test seviyesi geçerli=" + markerSeverityValid +
                    ", review dışı seviyeler=" + nonReviewRules.joinToString { "${it.ruleName}=${it.severity}" } +
                    ", hata=" + (result.error ?: "yok")
            }
        } catch (e: Exception) {
            "YARA-X test hatası: " + (e.message ?: e.javaClass.simpleName)
        } finally {
            testFile.delete()
        }
    }

    internal data class ArchiveBudget(
        var entries: Int = 0,
        var expandedBytes: Long = 0L,
        var bytes: Long = 0L,
        var processedBytes: Long = 0L,
        var scannedEntries: Int = 0,
        var unreadableEntries: Int = 0,
        var unsupportedEntries: Int = 0,
        var oversizedEntries: Int = 0,
        var depthLimitedEntries: Int = 0,
        var depthLimitReached: Boolean = false,
        var expandedLimitReached: Boolean = false,
        var temporaryStorageLimitReached: Boolean = false,
        var quickSkippedEntries: Int = 0,
        val lowResourceQuickMode: Boolean = false,
        var limited: Boolean = false
    ) {
        /** Only deterministic QUICK-policy omissions may be cached while remaining partial. */
        val isCacheableQuickPartial: Boolean
            get() = lowResourceQuickMode && quickSkippedEntries > 0 && limited &&
                unreadableEntries == 0 && unsupportedEntries == 0 && oversizedEntries == 0 &&
                depthLimitedEntries == 0 && !depthLimitReached && !expandedLimitReached &&
                !temporaryStorageLimitReached
    }

    fun scanFile(
        context: Context,
        file: File,
        precomputedSha256: String? = null,
        lowResourceMode: Boolean = false,
        quickMode: Boolean = false,
        installedPackageName: String? = null,
        knownHashes: Set<String> = emptySet(),
        cachedRawResult: YaraScanResult? = null,
        onRawResult: ((YaraScanResult) -> Unit)? = null,
        onProgress: ((YaraScanProgress) -> Unit)? = null
    ): YaraScanResult {
        if (!isCandidate(file)) return YaraScanResult(emptyList())
        if (shouldSkipYaraBySize(file.extension, file.length(), lowResourceMode)) {
            return YaraScanResult(emptyList())
        }
        // A validated complete cached result does not need to initialize the native engine.
        if (cachedRawResult == null && !initialize(context)) {
            return YaraScanResult(emptyList(), "YARA-X başlatılamadı: ${status()}", coverageIncomplete = true)
        }
        val exactInstalledCopy = when {
            !installedPackageName.isNullOrBlank() -> matchesExactInstalledPackagePath(
                context, file, precomputedSha256, installedPackageName
            )
            file.extension.equals("apk", ignoreCase = true) ->
                matchesExactInstalledPackageCopy(context, file, precomputedSha256)
            else -> false
        }
        val readLock = rulesLock.readLock()
        readLock.lock()
        try {
            val rawResult = cachedRawResult ?: run {
                val rules = compiledRules
                    ?: return YaraScanResult(emptyList(), initializationError ?: "YARA-X motoru başlatılmadı", coverageIncomplete = true)
                try {
                    val scanner = scannerFor(rules)
                    val extractDir = File(context.cacheDir, "yara-extract")
                    if (!extractDir.exists() && !extractDir.mkdirs()) error("YARA geçici klasörü açılamadı.")
                    val matches = linkedMapOf<String, YaraRuleMatch>()
                    val archiveBudget = ArchiveBudget(
                        lowResourceQuickMode = lowResourceMode && quickMode
                    )
                    val embeddedHashMatches = linkedMapOf<Pair<String, String>, YaraEmbeddedHashMatch>()
                    val extension = file.extension.lowercase()
                    val scanError = if (extension in archiveExtensions) {
                        scanArchive(
                            scanner, file, matches, knownHashes, embeddedHashMatches,
                            archiveBudget, depth = 0, tempDir = extractDir, onProgress = onProgress
                        )
                    } else {
                        val error = addMatches(matches, scanner.scanFile(file.absolutePath), null)
                        if (error == null) {
                            runCatching { onProgress?.invoke(YaraScanProgress(0, file.length().coerceAtLeast(0L))) }
                        }
                        error
                    }
                    val coverageNote = when {
                        extension in archiveExtensions -> archiveCoverageNote(file.name, archiveBudget)
                        extension in unsupportedArchiveExtensions -> "YARA-X KISMİ KAPSAM: .${extension} kapsayıcısının ham baytları incelendi; iç girdiler bu biçim için açılamadı."
                        else -> null
                    }
                    val coverageIncomplete = scanError != null || extension in unsupportedArchiveExtensions ||
                        (extension in archiveExtensions && (
                            archiveBudget.limited || archiveBudget.unreadableEntries > 0 ||
                                archiveBudget.oversizedEntries > 0 ||
                                archiveBudget.quickSkippedEntries > 0
                            ))
                    YaraScanResult(
                        matches.values.toList(),
                        error = scanError,
                        skippedReason = coverageNote,
                        coverageIncomplete = coverageIncomplete,
                        knownHashMatches = embeddedHashMatches.values.toList(),
                        cacheablePartial = scanError == null && archiveBudget.isCacheableQuickPartial,
                        archiveEntriesScanned = archiveBudget.scannedEntries.coerceAtLeast(0),
                        contentBytesProcessed = if (extension in archiveExtensions) {
                            archiveBudget.processedBytes.coerceAtLeast(0L)
                        } else {
                            file.length().coerceAtLeast(0L)
                        }
                    )
                } catch (error: Throwable) {
                    YaraScanResult(
                        emptyList(),
                        error.message ?: error.javaClass.simpleName,
                        coverageIncomplete = true
                    )
                }
            }

            // Persist only the unfiltered engine result. Installed-package suppression is
            // evaluated again on every use, so a cache hit never freezes trust-policy state.
            if (cachedRawResult == null) {
                runCatching { onRawResult?.invoke(rawResult) }
            }
            val retainedMatches = InstalledPackageYaraPolicy.filterMatches(
                rawResult.matches,
                exactInstalledApkCopy = exactInstalledCopy
            )
            val suppressedCount = rawResult.matches.size - retainedMatches.size
            val suppressionNote = if (suppressedCount > 0) {
                "APK'nin paket adı, güncel imza sertifikası kümesi ve dosyanın SHA-256 değeri kurulu APK kaynak/split dosyasıyla birebir eşleşti. Yinelenen düşük güvenli review/test YARA eşleşmesinden ${suppressedCount} tanesi rapor dışı bırakıldı; high/critical seviyeli eşleşmeler korunur. Bu bir güvenlik garantisi değildir; APK risk değerlendirmesi devam eder."
            } else null
            val note = listOfNotNull(suppressionNote, rawResult.skippedReason)
                .joinToString(" ")
                .takeIf { it.isNotBlank() }
            return rawResult.copy(matches = retainedMatches, skippedReason = note)
        } finally {
            readLock.unlock()
        }
    }

    @Suppress("DEPRECATION")
    private fun matchesExactInstalledPackagePath(
        context: Context,
        apk: File,
        precomputedSha256: String?,
        installedPackageName: String
    ): Boolean {
        val packageManager = context.packageManager
        val signingFlags = if (Build.VERSION.SDK_INT >= 28) {
            PackageManager.GET_SIGNING_CERTIFICATES
        } else {
            PackageManager.GET_SIGNATURES
        }
        return runCatching {
            val installed = if (Build.VERSION.SDK_INT >= 33) {
                packageManager.getPackageInfo(
                    installedPackageName,
                    PackageManager.PackageInfoFlags.of(signingFlags.toLong())
                )
            } else {
                packageManager.getPackageInfo(installedPackageName, signingFlags)
            }
            if (signerSha256(installed).isEmpty()) return@runCatching false
            val installedApp = installed.applicationInfo ?: return@runCatching false
            val installedPaths = buildList {
                installedApp.sourceDir?.takeIf { it.isNotBlank() }?.let(::add)
                installedApp.splitSourceDirs?.filter { it.isNotBlank() }?.let(::addAll)
            }
            val scannedPath = apk.canonicalPath
            val exactInstalledPath = installedPaths.any { path ->
                runCatching { File(path).canonicalPath == scannedPath }.getOrDefault(false)
            }
            if (!exactInstalledPath) return@runCatching false
            val scannedHash = precomputedSha256
                ?.takeIf { it.matches(Regex("(?i)[0-9a-f]{64}")) }
                ?: sha256File(apk)
                ?: return@runCatching false
            val installedFile = installedPaths.firstOrNull { path ->
                runCatching { File(path).canonicalPath == scannedPath }.getOrDefault(false)
            }?.let(::File) ?: return@runCatching false
            if (!installedFile.isFile || installedFile.length() != apk.length()) return@runCatching false
            // The scanner already computed this exact file's SHA-256. Re-reading the
            // same immutable source here would double the I/O cost for every installed APK.
            InstalledPackageYaraPolicy.isExactFileHashMatch(scannedHash, setOf(scannedHash))
        }.getOrDefault(false)
    }

    @Suppress("DEPRECATION")
    private fun matchesExactInstalledPackageCopy(
        context: Context,
        apk: File,
        precomputedSha256: String?
    ): Boolean {
        val packageManager = context.packageManager
        val signingFlags = if (Build.VERSION.SDK_INT >= 28) {
            PackageManager.GET_SIGNING_CERTIFICATES
        } else {
            PackageManager.GET_SIGNATURES
        }
        return runCatching {
            val archive = packageManager.getPackageArchiveInfo(apk.absolutePath, signingFlags)
                ?: return@runCatching false
            val packageName = archive.packageName?.takeIf { it.isNotBlank() }
                ?: return@runCatching false
            val installed = if (Build.VERSION.SDK_INT >= 33) {
                packageManager.getPackageInfo(
                    packageName,
                    PackageManager.PackageInfoFlags.of(signingFlags.toLong())
                )
            } else {
                packageManager.getPackageInfo(packageName, signingFlags)
            }
            if (!InstalledPackageYaraPolicy.hasSamePackageAndSigners(
                    scannedPackageName = packageName,
                    installedPackageName = installed.packageName,
                    scannedSignerSha256 = signerSha256(archive),
                    installedSignerSha256 = signerSha256(installed)
                )
            ) return@runCatching false

            val scannedHash = precomputedSha256
                ?.takeIf { it.matches(Regex("(?i)[0-9a-f]{64}")) }
                ?: sha256File(apk)
                ?: return@runCatching false
            val installedApp = installed.applicationInfo ?: return@runCatching false
            val installedPaths = ArrayList<String>()
            installedApp.sourceDir?.takeIf { it.isNotBlank() }?.let { installedPaths.add(it) }
            installedApp.splitSourceDirs?.forEach { path ->
                if (path.isNotBlank()) installedPaths.add(path)
            }
            val scannedCanonicalPath = runCatching { apk.canonicalPath }.getOrNull()
            val installedHashes = installedPaths.distinct().mapNotNull { path ->
                val installedFile = File(path)
                if (!installedFile.isFile || installedFile.length() != apk.length()) {
                    null
                } else {
                    val isSameFile = if (scannedCanonicalPath != null) {
                        runCatching { installedFile.canonicalPath == scannedCanonicalPath }.getOrDefault(false)
                    } else {
                        installedFile.absolutePath == apk.absolutePath
                    }
                    if (isSameFile) scannedHash else sha256File(installedFile)
                }
            }.toSet()
            InstalledPackageYaraPolicy.isExactFileHashMatch(scannedHash, installedHashes)
        }.getOrDefault(false)
    }

    private fun sha256File(file: File): String? {
        if (!file.isFile) return null
        val cacheKey = "${file.absolutePath}|${file.length()}|${file.lastModified()}"
        installedApkDigestCache[cacheKey]?.let { return it }
        val digest = MessageDigest.getInstance("SHA-256")
        val buffer = ByteArray(64 * 1024)
        FileInputStream(file).use { input ->
            while (true) {
                val count = input.read(buffer)
                if (count < 0) break
                if (count == 0) continue
                digest.update(buffer, 0, count)
            }
        }
        val hash = digest.digest().joinToString("") { byte ->
            "%02x".format(byte.toInt() and 0xff)
        }
        if (installedApkDigestCache.size > 256) installedApkDigestCache.clear()
        return installedApkDigestCache.putIfAbsent(cacheKey, hash) ?: hash
    }

    @Suppress("DEPRECATION")
    private fun signerSha256(info: PackageInfo): Set<String> {
        val signers = if (Build.VERSION.SDK_INT >= 28) {
            info.signingInfo?.apkContentsSigners?.toList()
        } else {
            info.signatures?.toList()
        }
        return signers.orEmpty().mapNotNull { signature ->
            runCatching {
                MessageDigest.getInstance("SHA-256").digest(signature.toByteArray())
                    .joinToString("") { byte -> "%02X".format(byte) }
            }.getOrNull()
        }.toSet()
    }

    private fun scannerFor(rules: Rules): Scanner {
        var scanner = scannerLocal.get()
        if (scanner == null || !scanner.isOpen) {
            if (scanner != null) scannerInstances.remove(scanner)
            scanner = Scanner(rules)
            SCAN_TIMEOUT_SECONDS?.let { scanner.setTimeout(it) }
            scanner.setMaxMatchesPerPattern(16)
            scanner.useMmap(true)
            scannerInstances.add(scanner)
            scannerLocal.set(scanner)
        }
        return scanner
    }

    /** Called only while holding the rules write lock, after all active scans finish. */
    private fun closeAllScanners() {
        scannerInstances.forEach { scanner ->
            runCatching { scanner.close() }
        }
        scannerInstances.clear()
        scannerLocal.remove()
    }

    private fun scanArchive(
        scanner: Scanner,
        archive: File,
        matches: MutableMap<String, YaraRuleMatch>,
        knownHashes: Set<String>,
        embeddedHashMatches: MutableMap<Pair<String, String>, YaraEmbeddedHashMatch>,
        budget: ArchiveBudget,
        depth: Int,
        tempDir: File,
        onProgress: ((YaraScanProgress) -> Unit)?
    ): String? {
        if (depth > MAX_ARCHIVE_DEPTH) {
            budget.depthLimitReached = true
            budget.limited = true
            budget.depthLimitedEntries++
            return null
        }
        return when (archive.extension.lowercase()) {
            "rar" -> scanRarArchive(
                scanner, archive, matches, knownHashes, embeddedHashMatches,
                budget, depth, tempDir, onProgress
            )
            "7z" -> scan7zArchive(
                scanner, archive, matches, knownHashes, embeddedHashMatches,
                budget, depth, tempDir, onProgress
            )
            else -> scanZipArchive(
                scanner, archive, matches, knownHashes, embeddedHashMatches,
                budget, depth, tempDir, onProgress
            )
        }
    }

    private class ArchiveExpansionLimitException : IOException("Arşiv açma bütçesi aşıldı")

    private fun causedByArchiveExpansionLimit(error: Throwable): Boolean {
        var cause: Throwable? = error
        while (cause != null) {
            if (cause is ArchiveExpansionLimitException) return true
            if (cause.cause === cause) break
            cause = cause.cause
        }
        return false
    }

    /**
     * Extracts one archive member to a temporary file with both an expanded-byte
     * budget and a live free-disk reserve. The file is never written outside the
     * private cache directory, and archive paths are never used as filesystem paths.
     */
    private fun scanExtractedArchiveEntry(
        scanner: Scanner,
        entryName: String,
        declaredSize: Long,
        extract: (OutputStream) -> Unit,
        matches: MutableMap<String, YaraRuleMatch>,
        knownHashes: Set<String>,
        embeddedHashMatches: MutableMap<Pair<String, String>, YaraEmbeddedHashMatch>,
        budget: ArchiveBudget,
        depth: Int,
        tempDir: File,
        onProgress: ((YaraScanProgress) -> Unit)?,
        skipYaraForEntry: Boolean = false
    ): String? {
        if (!shouldScanArchiveEntryName(entryName)) return null
        if (budget.expandedBytes >= MAX_ARCHIVE_EXPANDED_BYTES) {
            budget.expandedLimitReached = true
            budget.limited = true
            return null
        }

        val availableBytes = runCatching { StatFs(tempDir.absolutePath).availableBytes }.getOrDefault(0L)
        val diskBudget = (availableBytes - (32L * 1024L * 1024L)).coerceAtLeast(0L)
        val totalRemaining = (MAX_ARCHIVE_EXPANDED_BYTES - budget.expandedBytes).coerceAtLeast(0L)
        val remaining = minOf(totalRemaining, diskBudget)
        if (remaining <= 0L) {
            if (diskBudget <= totalRemaining) budget.temporaryStorageLimitReached = true
            else budget.expandedLimitReached = true
            budget.limited = true
            return null
        }
        if (declaredSize >= 0L && declaredSize > remaining) {
            budget.limited = true
            if (declaredSize > totalRemaining) budget.expandedLimitReached = true
            else budget.oversizedEntries++
            if (diskBudget < totalRemaining && declaredSize > diskBudget) {
                budget.temporaryStorageLimitReached = true
            }
            return null
        }

        val suffix = entryName.substringAfterLast('.', "bin")
            .lowercase()
            .filter { it.isLetterOrDigit() }
            .take(8)
            .ifBlank { "bin" }
        val temp = try {
            File.createTempFile("entry-", ".$suffix", tempDir)
        } catch (error: Exception) {
            budget.temporaryStorageLimitReached = true
            budget.limited = true
            return null
        }

        var written = 0L
        var exceededBudget = false
        try {
            try {
                FileOutputStream(temp).use { raw ->
                    val boundedOutput = object : FilterOutputStream(raw) {
                        override fun write(value: Int) {
                            if (written >= remaining) {
                                exceededBudget = true
                                throw ArchiveExpansionLimitException()
                            }
                            out.write(value)
                            written++
                            budget.processedBytes++
                        }

                        override fun write(bytes: ByteArray, offset: Int, length: Int) {
                            if (length < 0 || written + length.toLong() > remaining) {
                                exceededBudget = true
                                throw ArchiveExpansionLimitException()
                            }
                            out.write(bytes, offset, length)
                            written += length.toLong()
                            budget.processedBytes += length.toLong()
                            if (written % (1024L * 1024L) < length.toLong()) {
                                runCatching {
                                    onProgress?.invoke(YaraScanProgress(budget.scannedEntries, budget.processedBytes))
                                }
                            }
                        }

                        override fun close() {
                            flush()
                        }
                    }
                    extract(boundedOutput)
                    boundedOutput.flush()
                }
            } catch (_: ArchiveExpansionLimitException) {
                budget.limited = true
                if (diskBudget <= totalRemaining) budget.temporaryStorageLimitReached = true
                else budget.expandedLimitReached = true
                return null
            } catch (error: Exception) {
                if (causedByArchiveExpansionLimit(error)) {
                    budget.limited = true
                    if (diskBudget <= totalRemaining) budget.temporaryStorageLimitReached = true
                    else budget.expandedLimitReached = true
                } else {
                    budget.unreadableEntries++
                    budget.limited = true
                }
                return null
            }

            budget.entries++
            budget.expandedBytes += written
            val entryHash = if (shouldHashEmbeddedArchiveEntries(knownHashes)) sha256File(temp) else null
            if (entryHash != null && entryHash in knownHashes) {
                embeddedHashMatches[entryName to entryHash] =
                    YaraEmbeddedHashMatch(entryName, entryHash)
            }

            // On a low-resource QUICK scan, static resources are still extracted
            // and exact-hash checked when a threat feed is available. Only their
            // expensive YARA pass is omitted; the archive is explicitly partial.
            if (
                skipYaraForEntry ||
                (budget.lowResourceQuickMode && isQuickLowPriorityArchiveEntryName(entryName))
            ) {
                budget.quickSkippedEntries++
                budget.limited = true
                return null
            }

            val extension = temp.extension.lowercase()
            if (extension in unsupportedArchiveExtensions) {
                budget.limited = true
                budget.unsupportedEntries++
                budget.bytes += written
                budget.scannedEntries++
                val entryScanError = addMatches(matches, scanner.scanFile(temp.absolutePath), entryName)
                runCatching { onProgress?.invoke(YaraScanProgress(budget.scannedEntries, budget.processedBytes)) }
                if (entryScanError != null) {
                    return "YARA arşiv girdisi taranamadı ($entryName): $entryScanError"
                }
            } else if (extension in archiveExtensions) {
                if (depth < MAX_ARCHIVE_DEPTH) {
                    val nestedError = scanArchive(
                        scanner, temp, matches, knownHashes, embeddedHashMatches,
                        budget, depth + 1, tempDir, onProgress
                    )
                    if (nestedError != null) budget.unreadableEntries++
                } else {
                    budget.depthLimitReached = true
                    budget.limited = true
                    budget.depthLimitedEntries++
                }
            } else {
                budget.bytes += written
                budget.scannedEntries++
                val entryScanError = addMatches(matches, scanner.scanFile(temp.absolutePath), entryName)
                runCatching { onProgress?.invoke(YaraScanProgress(budget.scannedEntries, budget.processedBytes)) }
                if (entryScanError != null) {
                    return "YARA arşiv girdisi taranamadı ($entryName): $entryScanError"
                }
            }
        } finally {
            temp.delete()
        }
        return null
    }

    /**
     * RAR and 7z can use solid streams. Once extraction of one member fails,
     * later member offsets are not trusted and the archive scan must stop.
     */
    internal fun shouldStopSequentialArchiveAfterUnreadableEntry(
        unreadableBefore: Int,
        unreadableAfter: Int
    ): Boolean = unreadableAfter > unreadableBefore

    internal fun sequentialArchiveEntryFailureMessage(
        archiveLabel: String,
        entryName: String
    ): String = "$archiveLabel girdisi okunamadı ($entryName); sonraki girdiler doğrulanamadı."

    private fun scanRarArchive(
        scanner: Scanner,
        archive: File,
        matches: MutableMap<String, YaraRuleMatch>,
        knownHashes: Set<String>,
        embeddedHashMatches: MutableMap<Pair<String, String>, YaraEmbeddedHashMatch>,
        budget: ArchiveBudget,
        depth: Int,
        tempDir: File,
        onProgress: ((YaraScanProgress) -> Unit)?
    ): String? {
        return try {
            RarArchive(archive).use { rar ->
                if (rar.hasBrokenHeaders()) {
                    budget.unreadableEntries++
                    budget.limited = true
                }
                for (entry in rar.fileHeaders) {
                    if (entry.isDirectory()) continue
                    if (entry.isEncrypted() || entry.isSplitBefore() || entry.isSplitAfter()) {
                        budget.unreadableEntries++
                        budget.limited = true
                        return "RAR girdisi şifreli veya çok parçalı (${entry.getFileName()}); kalan arşiv kapsamı doğrulanamadı."
                    }
                    val unreadableBefore = budget.unreadableEntries
                    val entryError = scanExtractedArchiveEntry(
                        scanner = scanner,
                        entryName = entry.getFileName(),
                        declaredSize = entry.getFullUnpackSize(),
                        extract = { output -> rar.extractFile(entry, output) },
                        matches = matches,
                        knownHashes = knownHashes,
                        embeddedHashMatches = embeddedHashMatches,
                        budget = budget,
                        depth = depth,
                        tempDir = tempDir,
                        onProgress = onProgress
                    )
                    if (!entryError.isNullOrBlank()) return entryError
                    // A failed extraction may leave a solid RAR decoder mid-stream.
                    // Stop here rather than risk interpreting later entries incorrectly.
                    if (shouldStopSequentialArchiveAfterUnreadableEntry(unreadableBefore, budget.unreadableEntries)) {
                        return sequentialArchiveEntryFailureMessage("RAR", entry.getFileName())
                    }
                    if (budget.expandedLimitReached || budget.temporaryStorageLimitReached) break
                }
            }
            null
        } catch (error: Throwable) {
            budget.unreadableEntries++
            budget.limited = true
            "RAR arşiv içeriği taranamadı: " + (error.message ?: error.javaClass.simpleName)
        }
    }

    private fun scan7zArchive(
        scanner: Scanner,
        archive: File,
        matches: MutableMap<String, YaraRuleMatch>,
        knownHashes: Set<String>,
        embeddedHashMatches: MutableMap<Pair<String, String>, YaraEmbeddedHashMatch>,
        budget: ArchiveBudget,
        depth: Int,
        tempDir: File,
        onProgress: ((YaraScanProgress) -> Unit)?
    ): String? {
        return try {
            SevenZFile.builder().setFile(archive).get().use { sevenZ ->
                while (true) {
                    val entry = sevenZ.nextEntry ?: break
                    if (entry.isDirectory || !entry.hasStream()) continue
                    val unreadableBefore = budget.unreadableEntries
                    val entryError = scanExtractedArchiveEntry(
                        scanner = scanner,
                        entryName = entry.name ?: "unnamed.bin",
                        declaredSize = entry.size,
                        extract = { output ->
                            val buffer = ByteArray(32 * 1024)
                            while (true) {
                                val count = sevenZ.read(buffer, 0, buffer.size)
                                if (count < 0) break
                                if (count == 0) continue
                                output.write(buffer, 0, count)
                            }
                        },
                        matches = matches,
                        knownHashes = knownHashes,
                        embeddedHashMatches = embeddedHashMatches,
                        budget = budget,
                        depth = depth,
                        tempDir = tempDir,
                        onProgress = onProgress
                    )
                    if (!entryError.isNullOrBlank()) return entryError
                    // SevenZ solid streams cannot be trusted after a failed/partial
                    // extraction. Stop rather than falsely continuing at a bad offset.
                    if (shouldStopSequentialArchiveAfterUnreadableEntry(unreadableBefore, budget.unreadableEntries)) {
                        return sequentialArchiveEntryFailureMessage("7z", entry.name ?: "unnamed.bin")
                    }
                    if (budget.expandedLimitReached || budget.temporaryStorageLimitReached) break
                }
            }
            null
        } catch (error: Throwable) {
            budget.unreadableEntries++
            budget.limited = true
            "7z arşiv içeriği taranamadı: " + (error.message ?: error.javaClass.simpleName)
        }
    }

    private fun shouldScanArchiveEntryName(name: String): Boolean {
        val normalized = name.lowercase().removePrefix("./")
        return !normalized.endsWith(".yar") && !normalized.endsWith(".yara")
    }

    private fun isQuickLowPriorityArchiveEntryName(name: String): Boolean {
        val fileName = name.substringAfterLast('/')
        val extension = fileName.substringAfterLast('.', "").lowercase()
        return extension in quickLowPriorityArchiveExtensions
    }

    private fun scanZipArchive(
        scanner: Scanner,
        archive: File,
        matches: MutableMap<String, YaraRuleMatch>,
        knownHashes: Set<String>,
        embeddedHashMatches: MutableMap<Pair<String, String>, YaraEmbeddedHashMatch>,
        budget: ArchiveBudget,
        depth: Int,
        tempDir: File,
        onProgress: ((YaraScanProgress) -> Unit)?
    ): String? {
        if (depth > MAX_ARCHIVE_DEPTH) {
            budget.depthLimitReached = true
            budget.limited = true
            budget.depthLimitedEntries++
            return null
        }
        try {
            ZipFile(archive).use { zip ->
                val iterator = zip.entries()
                while (iterator.hasMoreElements()) {
                    val entry = iterator.nextElement()
                    if (entry.isDirectory || !shouldScanArchiveEntry(entry)) continue
                    if (budget.lowResourceQuickMode && isQuickLowPriorityArchiveEntryName(entry.name)) {
                        // ZIP supports independent entry streams. When exact threat hashes
                        // are available, inspect the member hash without spending CPU on YARA.
                        if (!shouldHashEmbeddedArchiveEntries(knownHashes)) {
                            budget.quickSkippedEntries++
                            budget.limited = true
                            continue
                        }
                        val entryError = scanExtractedArchiveEntry(
                            scanner = scanner,
                            entryName = entry.name,
                            declaredSize = entry.size,
                            extract = { output ->
                                zip.getInputStream(entry).use { input ->
                                    val buffer = ByteArray(32 * 1024)
                                    while (true) {
                                        val count = input.read(buffer)
                                        if (count < 0) break
                                        if (count == 0) continue
                                        output.write(buffer, 0, count)
                                    }
                                }
                            },
                            matches = matches,
                            knownHashes = knownHashes,
                            embeddedHashMatches = embeddedHashMatches,
                            budget = budget,
                            depth = depth,
                            tempDir = tempDir,
                            onProgress = onProgress,
                            skipYaraForEntry = true
                        )
                        if (!entryError.isNullOrBlank()) return entryError
                        continue
                    }
                    if (budget.expandedBytes >= MAX_ARCHIVE_EXPANDED_BYTES) {
                        budget.expandedLimitReached = true
                        budget.limited = true
                        break
                    }

                    // Reserve free cache space so a compressed archive cannot fill the device.
                    val availableBytes = runCatching { StatFs(tempDir.absolutePath).availableBytes }.getOrDefault(0L)
                    val diskBudget = (availableBytes - (32L * 1024L * 1024L)).coerceAtLeast(0L)
                    val remaining = minOf(MAX_ARCHIVE_EXPANDED_BYTES - budget.expandedBytes, diskBudget)
                    if (remaining <= 0L) {
                        budget.temporaryStorageLimitReached = true
                        budget.limited = true
                        break
                    }
                    if (entry.size >= 0L && entry.size > remaining) {
                        // Skip only this oversized member; later smaller entries may still fit.
                        budget.limited = true
                        budget.oversizedEntries++
                        continue
                    }

                    val suffix = entry.name.substringAfterLast('.', "bin")
                        .lowercase()
                        .filter { it.isLetterOrDigit() }
                        .take(8)
                        .ifBlank { "bin" }
                    val temp = File.createTempFile("entry-", ".$suffix", tempDir)
                    try {
                        var written = 0L
                        var lastReportedBytes = 0L
                        var exceededBudget = false
                        val copied = try {
                            zip.getInputStream(entry).use { input ->
                                FileOutputStream(temp).use { output ->
                                    val buffer = ByteArray(32 * 1024)
                                    var valid = true
                                    while (true) {
                                        val count = input.read(buffer)
                                        if (count < 0) break
                                        written += count
                                        budget.processedBytes += count.toLong()
                                        if (written > remaining) {
                                            valid = false
                                            exceededBudget = true
                                            break
                                        }
                                        output.write(buffer, 0, count)
                                        // Publish decompressed bytes during large entry extraction.
                                        if (written - lastReportedBytes >= 1024L * 1024L) {
                                            runCatching {
                                                onProgress?.invoke(
                                                    YaraScanProgress(
                                                        budget.scannedEntries,
                                                        budget.processedBytes
                                                    )
                                                )
                                            }
                                            lastReportedBytes = written
                                        }
                                    }
                                    valid
                                }
                            }
                        } catch (_: Exception) {
                            budget.unreadableEntries++
                            false
                        }
                        if (!copied) {
                            if (exceededBudget) budget.limited = true
                            continue
                        }

                        budget.entries++
                        budget.expandedBytes += written
                        // Embedded-entry hashing is needed only when a validated
                        // threat-hash set exists; YARA signatures remain active either way.
                        val entryHash = if (shouldHashEmbeddedArchiveEntries(knownHashes)) sha256File(temp) else null
                        if (entryHash != null && entryHash in knownHashes) {
                            embeddedHashMatches[entry.name to entryHash] =
                                YaraEmbeddedHashMatch(entry.name, entryHash)
                        }

                        if (temp.extension.lowercase() in unsupportedArchiveExtensions) {
                            // Detect what is visible in the packed container, but do not call it fully inspected.
                            budget.limited = true
                            budget.unsupportedEntries++
                            budget.bytes += written
                            budget.scannedEntries++
                            val entryScanError = addMatches(matches, scanner.scanFile(temp.absolutePath), entry.name)
                            runCatching { onProgress?.invoke(YaraScanProgress(budget.scannedEntries, budget.processedBytes)) }
                            if (entryScanError != null) {
                                return "YARA arşiv girdisi taranamadı (${entry.name}): $entryScanError"
                            }
                        } else if (temp.extension.lowercase() in archiveExtensions) {
                            if (depth < MAX_ARCHIVE_DEPTH) {
                                val nestedError = scanArchive(
                                    scanner, temp, matches, knownHashes, embeddedHashMatches,
                                    budget, depth + 1, tempDir, onProgress
                                )
                                if (nestedError != null) budget.unreadableEntries++
                            } else {
                                budget.depthLimitReached = true
                                budget.limited = true
                                budget.depthLimitedEntries++
                            }
                        } else {
                            budget.bytes += written
                            budget.scannedEntries++
                            val entryScanError = addMatches(matches, scanner.scanFile(temp.absolutePath), entry.name)
                            runCatching { onProgress?.invoke(YaraScanProgress(budget.scannedEntries, budget.processedBytes)) }
                            if (entryScanError != null) {
                                return "YARA arşiv girdisi taranamadı (${entry.name}): $entryScanError"
                            }
                        }
                    } finally {
                        temp.delete()
                    }
                }
            }
        } catch (error: Throwable) {
            return "YARA arşiv içeriği taranamadı: " + (error.message ?: error.javaClass.simpleName)
        }
        return null
    }

    internal fun archiveCoverageNote(fileName: String, budget: ArchiveBudget): String? {
        val reasons = mutableListOf<String>()
        if (budget.unreadableEntries > 0) {
            reasons += "${budget.unreadableEntries} şifreli/bozuk/okunamayan arşiv girdisi açılamadı"
        }
        if (budget.unsupportedEntries > 0) {
            reasons += "${budget.unsupportedEntries} desteklenmeyen arşiv biçimli girdi yalnızca ham bayt düzeyinde incelendi"
        }
        if (budget.oversizedEntries > 0) {
            reasons += "${budget.oversizedEntries} girdi tekil güvenli açma sınırını aştı"
        }
        if (budget.depthLimitedEntries > 0) {
            reasons += "${budget.depthLimitedEntries} iç içe arşiv girdisi derinlik sınırı nedeniyle açılamadı"
        }
        if (budget.quickSkippedEntries > 0) {
            reasons += "hızlı modda düşük öncelikli medya/yazı tipi/kaynak dosyalarından ${budget.quickSkippedEntries} arşiv girdisi YARA-X içerik taramasına alınmadı"
        }
        if (budget.expandedLimitReached) {
            reasons += "toplam genişletilmiş veri sınırına ulaşıldı"
        }
        if (budget.temporaryStorageLimitReached) {
            reasons += "geçici depolama alanı güvenlik payı nedeniyle yetersiz kaldı"
        }
        if (budget.depthLimitReached) {
            reasons += "iç içe arşiv derinliği sınırına ulaşıldı"
        }
        if (reasons.isEmpty()) return null
        return "YARA-X KISMİ KAPSAM: $fileName için ${budget.scannedEntries} içerik girdisi, " +
            "${budget.bytes / (1024L * 1024L)} MB veri incelendi; " + reasons.joinToString("; ") +
            ". Atlanan girdiler temiz kabul edilmedi."
    }

    internal fun shouldScanArchiveEntry(
        entry: ZipEntry,
        lowResourceQuickMode: Boolean = false
    ): Boolean {
        if (entry.isDirectory) return false
        val name = entry.name.lowercase().removePrefix("./")
        // Bundled YARA sources are scanner policy, not payload; scanning them self-triggers rules.
        if (name.endsWith(".yar") || name.endsWith(".yara")) return false
        // Preserve executable, code-bearing, manifest, archive and unknown entries.
        // Only explicit static media/font/resource types are eligible for QUICK omission.
        return !lowResourceQuickMode || !isQuickLowPriorityArchiveEntryName(name)
    }

    private fun addMatches(
        destination: MutableMap<String, YaraRuleMatch>,
        json: String,
        sourceName: String?
    ): String? {
        val result = try {
            JSONObject(json)
        } catch (error: Exception) {
            return "YARA motorundan geçersiz sonuç alındı: ${error.message ?: error.javaClass.simpleName}"
        }
        val nativeError = result.optString("error").takeIf { it.isNotBlank() && it != "null" }
        if (nativeError != null) return nativeError
        val array = result.optJSONArray("matches") ?: return null
        for (index in 0 until array.length()) {
            val item = array.optJSONObject(index) ?: continue
            val metadata = item.optJSONObject("metadata")
            val name = item.optString("identifier", "unknown").take(120)
            val key = if (sourceName == null) name else "$name@$sourceName"
            destination.putIfAbsent(
                key,
                YaraRuleMatch(
                    ruleName = name,
                    severity = if (name == "Ceri_EICAR_Test_Signature") {
                        "test"
                    } else {
                        metadata?.optString("ceri_severity", "review")?.take(24) ?: "review"
                    },
                    sourceName = sourceName
                )
            )
        }
        return null
    }

    fun status(): String = when {
        compiledRules != null -> "YARA-X etkin"
        initializationError != null -> "YARA-X başlatılamadı: $initializationError"
        else -> "YARA-X henüz başlatılmadı"
    }
}
