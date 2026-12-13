package com.example.cepkalkan

import android.content.Context
import org.json.JSONObject
import org.revengi.abhi.yarax.Compiler
import org.revengi.abhi.yarax.Rules
import org.revengi.abhi.yarax.Scanner
import java.io.File

internal data class YaraRuleMatch(
    val ruleName: String,
    val severity: String
)

internal data class YaraScanResult(
    val matches: List<YaraRuleMatch>,
    val error: String? = null
)

/**
 * In-process YARA-X engine. The native library is loaded by the JNI wrapper.
 * Rules are compiled once and each scanner worker gets an independent native scanner.
 */
internal object YaraNativeEngine {
    private const val MAX_YARA_FILE_BYTES = 256L * 1024L * 1024L
    private const val SCAN_TIMEOUT_SECONDS = 4
    private val candidateExtensions = setOf(
        "apk", "apks", "xapk", "dex", "jar", "so", "elf", "exe", "dll",
        "bin", "sh", "js", "vbs", "ps1", "hta", "msi", "zip", "7z"
    )

    @Volatile private var compiledRules: Rules? = null
    @Volatile private var initializationError: String? = null
    private val compileLock = Any()
    private val scannerLocal = ThreadLocal<Scanner?>()

    fun isCandidate(file: File): Boolean =
        file.length() in 1..MAX_YARA_FILE_BYTES &&
            file.extension.lowercase() in candidateExtensions

    fun initialize(context: Context): Boolean {
        if (compiledRules != null) return true
        synchronized(compileLock) {
            if (compiledRules != null) return true
            var compiler: Compiler? = null
            try {
                compiler = Compiler()
                loadRuleSources(context).forEach { source ->
                    val error = compiler.addSource(source)
                    require(error == null) { "YARA kuralı derlenemedi: $error" }
                }
                compiledRules = compiler.build()
                initializationError = null
                scannerLocal.remove()
                return true
            } catch (error: Throwable) {
                initializationError = error.message ?: error.javaClass.simpleName
                runCatching { compiler?.close() }
                return false
            }
        }
    }

    fun importRules(context: Context, source: String): Int {
        val bytes = source.toByteArray(Charsets.UTF_8)
        require(bytes.size in 1..1_048_576) { "YARA kural dosyası boş veya 1 MB sınırını aşıyor." }
        require(Regex("""(?m)^\s*rule\s+[A-Za-z_][A-Za-z0-9_]*""").containsMatchIn(source)) { "Dosyada geçerli YARA kural başlığı bulunamadı." }
        synchronized(compileLock) {
            val validator = Compiler()
            try {
                loadRuleSources(context).forEach { current ->
                    val currentError = validator.addSource(current)
                    require(currentError == null) { "Mevcut YARA kuralları geçersiz: $currentError" }
                }
                val newError = validator.addSource(source)
                require(newError == null) { "Yeni YARA kuralı geçersiz: $newError" }
                validator.build().close()
            } finally {
                runCatching { validator.close() }
            }

            val directory = File(context.filesDir, "yara-rules")
            if (!directory.exists() && !directory.mkdirs()) error("YARA kural klasörü oluşturulamadı.")
            val custom = directory.listFiles()?.filter { it.isFile && it.extension.equals("yar", true) }.orEmpty()
            require(custom.size < 32) { "En fazla 32 özel YARA dosyası saklanabilir." }
            val digest = java.security.MessageDigest.getInstance("SHA-256").digest(bytes)
                .joinToString("") { "%02x".format(it) }
            val target = File(directory, digest + ".yar")
            if (!target.exists()) {
                val temp = File(directory, digest + ".tmp")
                temp.writeBytes(bytes)
                if (!temp.renameTo(target)) {
                    temp.delete()
                    error("YARA kuralı kaydedilemedi.")
                }
            }
            compiledRules?.close()
            compiledRules = null
            scannerLocal.remove()
            initializationError = null
            require(initialize(context)) { initializationError ?: "YARA-X yeniden başlatılamadı." }
            return directory.listFiles()?.count { it.isFile && it.extension.equals("yar", true) } ?: 0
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
            testFile.writeText("Çeri harmless scanner validation: EICAR-STANDARD-ANTIVIRUS-TEST-FILE", Charsets.US_ASCII)
            val result = scanFile(testFile)
            if (result.matches.any { it.ruleName == "Ceri_EICAR_Test_Signature" }) {
                "YARA-X motoru çalışıyor. Zararsız test işareti bulundu; bu gerçek zararlı yazılım testi değildir."
            } else {
                "YARA-X testi tamamlandı fakat test kuralı eşleşmedi: " + (result.error ?: "eşleşme yok")
            }
        } catch (e: Exception) {
            "YARA-X test hatası: " + (e.message ?: e.javaClass.simpleName)
        } finally {
            testFile.delete()
        }
    }

    fun scanFile(file: File): YaraScanResult {
        if (!isCandidate(file)) return YaraScanResult(emptyList())
        val rules = compiledRules
            ?: return YaraScanResult(emptyList(), initializationError ?: "YARA-X motoru başlatılmadı")
        return try {
            var scanner = scannerLocal.get()
            if (scanner == null || !scanner.isOpen) {
                scanner = Scanner(rules)
                scanner.setTimeout(SCAN_TIMEOUT_SECONDS)
                scanner.setMaxMatchesPerPattern(16)
                scanner.useMmap(true)
                scannerLocal.set(scanner)
            }
            val result = JSONObject(scanner.scanFile(file.absolutePath))
            if (result.has("error")) {
                YaraScanResult(emptyList(), result.optString("error"))
            } else {
                val array = result.optJSONArray("matches")
                val matches = buildList {
                    if (array != null) {
                        for (index in 0 until array.length()) {
                            val item = array.optJSONObject(index) ?: continue
                            val metadata = item.optJSONObject("metadata")
                            add(
                                YaraRuleMatch(
                                    ruleName = item.optString("identifier", "unknown").take(120),
                                    severity = metadata?.optString("ceri_severity", "review")?.take(24) ?: "review"
                                )
                            )
                        }
                    }
                }
                YaraScanResult(matches.distinctBy { it.ruleName })
            }
        } catch (error: Throwable) {
            YaraScanResult(emptyList(), error.message ?: error.javaClass.simpleName)
        }
    }

    fun status(): String = when {
        compiledRules != null -> "YARA-X etkin"
        initializationError != null -> "YARA-X başlatılamadı: $initializationError"
        else -> "YARA-X henüz başlatılmadı"
    }
}
