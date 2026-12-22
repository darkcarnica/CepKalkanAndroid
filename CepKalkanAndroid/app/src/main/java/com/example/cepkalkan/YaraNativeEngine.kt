package com.example.cepkalkan

import android.content.Context
import android.content.pm.PackageInfo
import android.content.pm.PackageManager
import android.os.Build
import org.json.JSONObject
import org.revengi.abhi.yarax.Compiler
import org.revengi.abhi.yarax.Rules
import org.revengi.abhi.yarax.Scanner
import java.io.File
import java.io.FileInputStream
import java.io.FileOutputStream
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

internal data class YaraScanResult(
    val matches: List<YaraRuleMatch>,
    val error: String? = null,
    val skippedReason: String? = null
)

/**
 * In-process YARA-X engine. The native library is loaded by the JNI wrapper.
 * Rules are compiled once and each scanner worker gets an independent native scanner.
 */
internal object YaraNativeEngine {
    private const val MAX_YARA_FILE_BYTES = 256L * 1024L * 1024L
    private const val LOW_RESOURCE_MAX_YARA_FILE_BYTES = 64L * 1024L * 1024L
    private const val SCAN_TIMEOUT_SECONDS = 3
    private const val MAX_ARCHIVE_ENTRY_BYTES = 32L * 1024L * 1024L
    private const val MAX_ARCHIVE_TOTAL_BYTES = 64L * 1024L * 1024L
    private const val MAX_ARCHIVE_ENTRIES = 32
    private const val MAX_ARCHIVE_SCAN_TIME_MS = 15_000L
    private val archiveExtensions = setOf("apk", "apks", "xapk", "jar", "zip")
    private val candidateExtensions = setOf(
        "apk", "apks", "xapk", "dex", "jar", "so", "elf", "exe", "dll",
        "bin", "sh", "js", "vbs", "ps1", "hta", "msi", "zip", "7z"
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

    fun isCandidate(file: File): Boolean =
        file.length() > 0L && file.extension.lowercase() in candidateExtensions

    internal fun isWithinYaraSizeLimit(fileSizeBytes: Long, lowResourceMode: Boolean): Boolean {
        val maximum = if (lowResourceMode) LOW_RESOURCE_MAX_YARA_FILE_BYTES else MAX_YARA_FILE_BYTES
        return fileSizeBytes in 1..maximum
    }

    internal fun shouldSkipYaraBySize(fileExtension: String, fileSizeBytes: Long, lowResourceMode: Boolean): Boolean =
        fileExtension.lowercase() !in archiveExtensions &&
            !isWithinYaraSizeLimit(fileSizeBytes, lowResourceMode)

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
            testFile.writeText(
                "EICAR-STANDARD-ANTIVIRUS-TEST-FILE\n" +
                    "android.permission.SEND_SMS\n" +
                    "android.permission.READ_SMS\n" +
                    "android.permission.RECEIVE_BOOT_COMPLETED\n" +
                    "android.permission.SYSTEM_ALERT_WINDOW\n" +
                    "android.permission.BIND_ACCESSIBILITY_SERVICE\n" +
                    "android.permission.GET_ACCOUNTS\n" +
                    "onAccessibilityEvent\n" +
                    "java/lang/Runtime;->exec\n" +
                    "java/lang/ProcessBuilder\n" +
                    "dalvik/system/DexClassLoader\n" +
                    "android.permission.REQUEST_INSTALL_PACKAGES\n" +
                    "android.app.Service\n" +
                    "android.permission.BIND_NOTIFICATION_LISTENER_SERVICE\n" +
                    "android.service.notification.NotificationListenerService\n" +
                    "android.content.ClipboardManager\n" +
                    "android.app.action.DEVICE_ADMIN_ENABLED\n" +
                    "java/net/HttpURLConnection\n" +
                    "java/net/Socket\n" +
                    "javax/crypto/Cipher\n" +
                    "AES/GCM/NoPadding\n" +
                    "ChaCha20-Poly1305\n" +
                    "android.permission.MANAGE_EXTERNAL_STORAGE\n" +
                    "java/io/File;->delete\n" +
                    "java/io/File;->renameTo\n" +
                    "android.intent.category.LAUNCHER\n" +
                    "android.intent.action.MAIN\n" +
                    "setComponentEnabledSetting\n" +
                    "android.webkit.WebView\n" +
                    "setJavaScriptEnabled\n" +
                    "addJavascriptInterface\n" +
                    "android/content/pm/PackageInstaller\n" +
                    "android.permission.READ_CONTACTS\n" +
                    "android.permission.INTERNET\n" +
                    "END-SELF-TEST",
                Charsets.US_ASCII
            )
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

    private data class ArchiveBudget(
        var entries: Int = 0,
        var bytes: Long = 0L,
        val startedAtMs: Long = System.currentTimeMillis(),
        var scannedEntries: Int = 0,
        var unreadableEntries: Int = 0,
        var oversizedEntries: Int = 0,
        var limited: Boolean = false
    )

    fun scanFile(
        context: Context,
        file: File,
        precomputedSha256: String? = null,
        lowResourceMode: Boolean = false,
        installedPackageName: String? = null
    ): YaraScanResult {
        if (!isCandidate(file)) return YaraScanResult(emptyList())
        if (shouldSkipYaraBySize(file.extension, file.length(), lowResourceMode)) {
            val limitMb = if (lowResourceMode) 64 else 256
            return YaraScanResult(
                emptyList(),
                skippedReason = "Kaynak koruması: ${file.length() / (1024L * 1024L)} MB aday dosyada YARA-X çalıştırılmadı (sınır ${limitMb} MB). SHA-256 kontrolü ve bilinen tehdit eşleşmesi denetimi uygulanmıştır; YARA sonucu yoktur."
            )
        }
        if (!initialize(context)) {
            return YaraScanResult(emptyList(), "YARA-X başlatılamadı: ${status()}")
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
            val rules = compiledRules
                ?: return YaraScanResult(emptyList(), initializationError ?: "YARA-X motoru başlatılmadı")
            return try {
                val scanner = scannerFor(rules)
                val extractDir = File(context.cacheDir, "yara-extract")
                if (!extractDir.exists() && !extractDir.mkdirs()) error("YARA geçici klasörü açılamadı.")
                val matches = linkedMapOf<String, YaraRuleMatch>()
                val archiveBudget = ArchiveBudget()
                val raw = if (file.extension.lowercase() in archiveExtensions) {
                    scanArchive(scanner, file, matches, archiveBudget, depth = 0, tempDir = extractDir)
                } else {
                    addMatches(matches, scanner.scanFile(file.absolutePath), null)
                }
                val allMatches = matches.values.toList()
                val retainedMatches = InstalledPackageYaraPolicy.filterMatches(
                    allMatches,
                    exactInstalledApkCopy = exactInstalledCopy
                )
                val suppressedCount = allMatches.size - retainedMatches.size
                val suppressionNote = if (suppressedCount > 0) {
                    "APK'nin paket adı, güncel imza sertifikası kümesi ve dosyanın SHA-256 değeri kurulu APK kaynak/split dosyasıyla birebir eşleşti. Yinelenen düşük güvenli review/test YARA eşleşmesinden $suppressedCount tanesi rapor dışı bırakıldı; high/critical seviyeli eşleşmeler korunur. Bu bir güvenlik garantisi değildir; APK risk değerlendirmesi devam eder."
                } else null
                val coverageNote = if (file.extension.lowercase() in archiveExtensions) {
                    archiveCoverageNote(file, archiveBudget, lowResourceMode)
                } else null
                val note = listOfNotNull(suppressionNote, coverageNote).joinToString(" ").ifBlank { null }
                YaraScanResult(retainedMatches, raw, skippedReason = note)
            } catch (error: Throwable) {
                YaraScanResult(emptyList(), error.message ?: error.javaClass.simpleName)
            }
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
            val installedHash = sha256File(installedFile) ?: return@runCatching false
            InstalledPackageYaraPolicy.isExactFileHashMatch(scannedHash, setOf(installedHash))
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
            scanner.setTimeout(SCAN_TIMEOUT_SECONDS)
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

    private fun scanPath(
        scanner: Scanner,
        file: File,
        matches: MutableMap<String, YaraRuleMatch>,
        budget: ArchiveBudget,
        depth: Int,
        tempDir: File
    ): String? {
        val directScanError = addMatches(matches, scanner.scanFile(file.absolutePath), null)
        if (directScanError != null) {
            return "YARA dosya taraması başarısız (${file.name}): $directScanError"
        }
        if (depth >= 2 || file.extension.lowercase() !in archiveExtensions) return null
        return scanArchive(scanner, file, matches, budget, depth, tempDir)
    }

    private fun scanArchive(
        scanner: Scanner,
        archive: File,
        matches: MutableMap<String, YaraRuleMatch>,
        budget: ArchiveBudget,
        depth: Int,
        tempDir: File
    ): String? {
        try {
            ZipFile(archive).use { zip ->
                val selectedEntries = mutableListOf<ZipEntry>()
                val iterator = zip.entries()
                while (iterator.hasMoreElements()) {
                    val entry = iterator.nextElement()
                    if (!entry.isDirectory && shouldScanArchiveEntry(entry)) selectedEntries += entry
                }
                // Scan executable and manifest content before optional assets so
                // large APKs spend their bounded budget on the most relevant entries.
                selectedEntries.sortWith(
                    compareBy<ZipEntry>({ archiveEntryPriority(it.name) }, { it.size.takeIf { size -> size >= 0L } ?: Long.MAX_VALUE })
                )

                for (entry in selectedEntries) {
                    if (budget.entries >= MAX_ARCHIVE_ENTRIES) {
                        budget.limited = true
                        break
                    }
                    if (System.currentTimeMillis() - budget.startedAtMs >= MAX_ARCHIVE_SCAN_TIME_MS) {
                        budget.limited = true
                        break
                    }
                    if (entry.size > MAX_ARCHIVE_ENTRY_BYTES) {
                        budget.oversizedEntries++
                        continue
                    }
                    if (budget.bytes >= MAX_ARCHIVE_TOTAL_BYTES) {
                        budget.limited = true
                        break
                    }

                    budget.entries++
                    val remaining = (MAX_ARCHIVE_TOTAL_BYTES - budget.bytes)
                        .coerceAtMost(MAX_ARCHIVE_ENTRY_BYTES)
                    val suffix = entry.name.substringAfterLast('.', "bin")
                        .lowercase()
                        .filter { it.isLetterOrDigit() }
                        .take(8)
                        .ifBlank { "bin" }
                    val temp = File.createTempFile("entry-", ".$suffix", tempDir)
                    try {
                        var written = 0L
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
                                        if (written > remaining) {
                                            valid = false
                                            exceededBudget = true
                                            break
                                        }
                                        output.write(buffer, 0, count)
                                    }
                                    valid
                                }
                            }
                        } catch (_: Exception) {
                            // Encrypted or damaged ZIP entries are isolated. They
                            // must not abort analysis of other readable APK entries.
                            budget.unreadableEntries++
                            false
                        }
                        if (!copied) {
                            if (exceededBudget) budget.limited = true
                            continue
                        }

                        budget.bytes += written
                        budget.scannedEntries++
                        if (temp.extension.lowercase() in archiveExtensions) {
                            if (depth < 1) {
                                val nestedError = scanArchive(scanner, temp, matches, budget, depth + 1, tempDir)
                                if (nestedError != null) budget.unreadableEntries++
                            } else {
                                budget.limited = true
                            }
                        } else {
                            val entryScanError = addMatches(matches, scanner.scanFile(temp.absolutePath), entry.name)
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

    private fun archiveEntryPriority(entryName: String): Int {
        val name = entryName.lowercase().removePrefix("./")
        val leaf = name.substringAfterLast('/')
        return when {
            leaf == "androidmanifest.xml" -> 0
            Regex("""classes\\d*\\.dex$""").matches(leaf) -> 1
            name.startsWith("lib/") && name.endsWith(".so") -> 2
            leaf.endsWith(".apk") || leaf.endsWith(".jar") -> 3
            name.startsWith("assets/") -> 4
            else -> 5
        }
    }

    private fun archiveCoverageNote(file: File, budget: ArchiveBudget, lowResourceMode: Boolean): String? {
        val fileLimit = if (lowResourceMode) LOW_RESOURCE_MAX_YARA_FILE_BYTES else MAX_YARA_FILE_BYTES
        val reasons = mutableListOf<String>()
        if (file.length() > fileLimit) reasons += "büyük arşivin tamamı yerine seçilmiş girdiler tarandı"
        if (budget.unreadableEntries > 0) reasons += "${budget.unreadableEntries} şifreli/okunamayan girdi atlandı"
        if (budget.oversizedEntries > 0) reasons += "${budget.oversizedEntries} girdi tekil boyut sınırını aştığı için atlandı"
        if (budget.limited) reasons += "arşiv tarama bütçesi nedeniyle kapsam kısmi"
        if (reasons.isEmpty()) return null
        return "YARA-X KISMİ KAPSAM: ${budget.scannedEntries} arşiv girdisi ve ${budget.bytes / (1024L * 1024L)} MB içerik tarandı; " +
            reasons.joinToString("; ") + ". SHA-256 ve bilinen tehdit hash kontrolü ayrıca uygulanmıştır."
    }

    internal fun shouldScanArchiveEntry(entry: ZipEntry): Boolean {
        val name = entry.name.lowercase().removePrefix("./")
        // Rule source files are policy definitions, not executable app payloads.
        // Scanning them causes the scanner to match its own embedded YARA rules.
        if (name.endsWith(".yar") || name.endsWith(".yara")) return false

        return name == "androidmanifest.xml" ||
            name.endsWith(".dex") ||
            name.endsWith(".so") ||
            name.endsWith(".jar") ||
            name.endsWith(".apk") ||
            name.startsWith("assets/")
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
