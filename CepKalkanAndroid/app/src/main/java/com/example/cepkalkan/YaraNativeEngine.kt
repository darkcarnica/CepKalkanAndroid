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
                val source = context.assets.open("yara/ceri-default.yar").bufferedReader(Charsets.UTF_8).use { it.readText() }
                val error = compiler.addSource(source)
                require(error == null) { "Varsayılan YARA kuralları derlenemedi: $error" }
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
