package com.example.cepkalkan

import android.content.Context
import java.io.File
import java.net.IDN
import java.net.URI
import java.util.Locale

internal object DomainBlocklist {
    private const val FILE_NAME = "ceri-blocked-domains.txt"
    private const val MAX_BYTES = 2L * 1024L * 1024L
    private const val MAX_DOMAINS = 100_000
    private val lock = Any()
    private data class FileStamp(val modified: Long, val length: Long)
    private val fileCache = HashMap<String, Pair<FileStamp, Set<String>>>()
    private var combinedManualStamp: FileStamp? = null
    private var combinedOnlineStamp: FileStamp? = null
    private var combinedDomains: Set<String> = emptySet()

    fun replace(context: Context, contents: String): Int {
        require(contents.toByteArray(Charsets.UTF_8).size in 1..MAX_BYTES) {
            "Alan adı listesi boş veya 2 MB sınırını aşıyor."
        }
        val domains = contents.lineSequence().flatMap { parseLine(it).asSequence() }.distinct().toSet()
        require(domains.isNotEmpty()) { "Listede geçerli alan adı bulunamadı." }
        require(domains.size <= MAX_DOMAINS) { "Alan adı listesi 100.000 kaydı aşıyor." }
        atomicWrite(file(context), domains.sorted().joinToString("\n", postfix = "\n"))
        invalidate(file(context))
        return domains.size
    }

    fun add(context: Context, rawDomain: String): Boolean {
        val domain = normalize(rawDomain) ?: return false
        val set = loadFile(file(context)).toMutableSet()
        if (domain in loadFile(onlineFile(context)) || !set.add(domain)) return false
        require(set.size <= MAX_DOMAINS) { "Alan adı listesi 100.000 kaydı aşıyor." }
        atomicWrite(file(context), set.sorted().joinToString("\n", postfix = "\n"))
        invalidate(file(context))
        return true
    }

    fun isBlocked(context: Context, rawHost: String): Boolean =
        isDomainBlocked(rawHost, load(context))

    internal fun isDomainBlocked(rawHost: String, entries: Set<String>): Boolean {
        val host = normalize(rawHost) ?: return false
        if (host in entries) return true
        val labels = host.split('.')
        for (i in 1 until labels.size) {
            if (labels.drop(i).joinToString(".") in entries) return true
        }
        return false
    }

    fun count(context: Context): Int = load(context).size

    private fun load(context: Context): Set<String> = synchronized(lock) {
        val manual = file(context)
        val online = onlineFile(context)
        val manualStamp = stamp(manual)
        val onlineStamp = stamp(online)
        if (manualStamp == combinedManualStamp && onlineStamp == combinedOnlineStamp) {
            return@synchronized combinedDomains
        }
        val merged = LinkedHashSet<String>()
        merged.addAll(loadFile(manual))
        merged.addAll(loadFile(online))
        combinedDomains = merged
        combinedManualStamp = manualStamp
        combinedOnlineStamp = onlineStamp
        combinedDomains
    }

    private fun stamp(file: File) = FileStamp(file.lastModified(), file.length())

    private fun loadFile(target: File): Set<String> {
        val key = target.absolutePath
        val currentStamp = stamp(target)
        synchronized(lock) {
            val cached = fileCache[key]
            if (cached != null && cached.first == currentStamp) return cached.second
            val domains = if (target.isFile && target.length() in 1..MAX_BYTES) {
                runCatching { target.readLines(Charsets.UTF_8).flatMap { parseLine(it) }.toSet() }.getOrDefault(emptySet())
            } else emptySet()
            fileCache[key] = currentStamp to domains
            return domains
        }
    }

    /** Replaces only the online list; manually imported and blocked domains remain separate. */
    fun replaceOnline(context: Context, contents: String): Int {
        require(contents.toByteArray(Charsets.UTF_8).size in 1..MAX_BYTES) {
            "Çevrimiçi alan adı listesi boş veya 2 MB sınırını aşıyor."
        }
        val generatedLine = contents.lineSequence().firstOrNull { it.startsWith("# Generated:") }
            ?: error("Alan adı kaynağında üretim tarihi bulunamadı.")
        val generatedText = generatedLine.substringAfter(':').trim().removeSuffix(" UTC").trim()
        val parser = java.text.SimpleDateFormat("yyyy-MM-dd'T'HH:mm:ss'Z'", java.util.Locale.US).apply {
            timeZone = java.util.TimeZone.getTimeZone("UTC")
            isLenient = false
        }
        val generatedAt = parser.parse(generatedText)?.time ?: error("Alan adı listesi tarihi okunamadı.")
        val now = System.currentTimeMillis()
        require(generatedAt <= now + 24L * 60L * 60L * 1000L) { "Alan adı listesi tarihi gelecekte görünüyor." }
        require(now - generatedAt <= 14L * 24L * 60L * 60L * 1000L) {
            "Alan adı listesi 14 günden eski; önceki çalışan liste korunuyor."
        }
        val domains = contents.lineSequence()
            .flatMap { parseLine(it).asSequence() }
            .filterNot { isIpAddress(it) }
            .distinct()
            .toList()
        require(domains.size in 50..100_000) {
            "Kaynakta beklenen aralıkta alan adı bulunamadı (${domains.size}); önceki liste korunuyor."
        }
        val target = onlineFile(context)
        val previousCount = loadFile(target).size
        if (previousCount >= 50 && domains.size < previousCount / 4) {
            error("Yeni alan adı listesi önceki listenin dörtte birinden küçük; önceki liste korundu.")
        }
        val downloaded = java.text.SimpleDateFormat("yyyy-MM-dd'T'HH:mm:ss'Z'", java.util.Locale.US).apply {
            timeZone = java.util.TimeZone.getTimeZone("UTC")
        }.format(java.util.Date(now))
        val payload = buildString {
            appendLine("# Çeri online domain protection feed")
            appendLine("# Source: ThreatCluster / Jam0k Public-Feeds-IOCs")
            appendLine("# License: GPL-3.0; TLP:CLEAR")
            appendLine("# Generated: ${generatedText} UTC")
            appendLine("# Downloaded: ${downloaded}")
            appendLine("# Domain count: ${domains.size}")
            domains.forEach { appendLine(it) }
        }
        atomicWrite(target, payload)
        invalidate(target)
        return domains.size
    }

    fun shouldRefreshOnline(context: Context): Boolean {
        val target = onlineFile(context)
        return !target.isFile || target.length() == 0L ||
            System.currentTimeMillis() - target.lastModified() >= 24L * 60L * 60L * 1000L
    }

    fun describe(context: Context): String {
        val online = onlineFile(context)
        val onlineCount = loadFile(online).size
        val manualCount = loadFile(file(context)).size
        if (onlineCount == 0) return "Çevrimiçi alan adı engel listesi henüz indirilmedi.\nElle eklenen alan adı: ${manualCount}"
        val generated = online.useLines { it.firstOrNull { line -> line.startsWith("# Generated:") }?.substringAfter(':')?.trim() } ?: "Bilinmiyor"
        val downloaded = online.useLines { it.firstOrNull { line -> line.startsWith("# Downloaded:") }?.substringAfter(':')?.trim() } ?: "Bilinmiyor"
        return "Çevrimiçi zararlı alan adı: ${onlineCount}\nKaynak verinin tarihi: ${generated}\nSon indirme: ${downloaded}\nElle eklenen alan adı: ${manualCount}"
    }

    private fun invalidate(target: File) = synchronized(lock) {
        fileCache.remove(target.absolutePath)
        combinedManualStamp = null
        combinedOnlineStamp = null
    }

    private fun file(context: Context) = File(context.filesDir, FILE_NAME)
    private fun onlineFile(context: Context) = File(context.filesDir, "ceri-online-domains.txt")

    private fun parseLine(raw: String): List<String> {
        val line = raw.substringBefore('#').trim()
        if (line.isEmpty()) return emptyList()
        val tokens = line.split(Regex("\\s+")).filter { it.isNotBlank() }
        val candidates = if (tokens.size > 1 && isIpAddress(tokens.first())) tokens.drop(1) else tokens.take(1)
        return candidates.mapNotNull { token ->
            val cleaned = token.removePrefix("||").removePrefix("*.").trimEnd('^', '|', '/', ':')
            normalize(cleaned)
        }
    }

    private fun normalize(raw: String): String? {
        val value = raw.trim().lowercase(Locale.ROOT).removePrefix("||").removePrefix("*.")
            .trimEnd('^', '|')
        if (value.isBlank() || value.contains('/') || value.contains('@') || value.contains(':')) return null
        return runCatching {
            val host = IDN.toASCII(value, IDN.USE_STD3_ASCII_RULES).lowercase(Locale.ROOT)
            host.takeIf {
                it.length in 3..253 && it.contains('.') &&
                    it.matches(Regex("[a-z0-9.-]+")) &&
                    !it.startsWith('.') && !it.endsWith('.') && !it.contains("..")
            }
        }.getOrNull()
    }

    private fun isIpAddress(value: String): Boolean =
        value == "0.0.0.0" || value == "127.0.0.1" || value == "::1" ||
            value.matches(Regex("""\d{1,3}(\.\d{1,3}){3}"""))

    private fun atomicWrite(target: File, contents: String) {
        val parent = target.parentFile ?: error("Kayıt klasörü bulunamadı.")
        if (!parent.exists() && !parent.mkdirs()) error("Kayıt klasörü oluşturulamadı.")
        val temp = File(parent, target.name + ".tmp")
        val backup = File(parent, target.name + ".bak")
        temp.writeText(contents, Charsets.UTF_8)
        if (backup.exists()) backup.delete()
        val hadOld = target.exists()
        if (hadOld && !target.renameTo(backup)) {
            temp.delete()
            error("Önceki liste yedeklenemedi.")
        }
        if (!temp.renameTo(target)) {
            temp.delete()
            if (hadOld) backup.renameTo(target)
            error("Yeni engel listesi kaydedilemedi.")
        }
        backup.delete()
    }
}
