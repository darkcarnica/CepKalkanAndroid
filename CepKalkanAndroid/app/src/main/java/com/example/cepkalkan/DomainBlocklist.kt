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
    @Volatile private var cachedModified = Long.MIN_VALUE
    @Volatile private var cachedDomains: Set<String> = emptySet()

    fun replace(context: Context, contents: String): Int {
        require(contents.toByteArray(Charsets.UTF_8).size in 1..MAX_BYTES) {
            "Alan adı listesi boş veya 2 MB sınırını aşıyor."
        }
        val domains = contents.lineSequence().flatMap { parseLine(it).asSequence() }.distinct().toSet()
        require(domains.isNotEmpty()) { "Listede geçerli alan adı bulunamadı." }
        require(domains.size <= MAX_DOMAINS) { "Alan adı listesi 100.000 kaydı aşıyor." }
        atomicWrite(file(context), domains.sorted().joinToString("\n", postfix = "\n"))
        synchronized(lock) {
            cachedDomains = domains
            cachedModified = file(context).lastModified()
        }
        return domains.size
    }

    fun add(context: Context, rawDomain: String): Boolean {
        val domain = normalize(rawDomain) ?: return false
        val set = load(context).toMutableSet()
        if (!set.add(domain)) return false
        require(set.size <= MAX_DOMAINS) { "Alan adı listesi 100.000 kaydı aşıyor." }
        atomicWrite(file(context), set.sorted().joinToString("\n", postfix = "\n"))
        synchronized(lock) {
            cachedDomains = set
            cachedModified = file(context).lastModified()
        }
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

    private fun load(context: Context): Set<String> {
        val target = file(context)
        val modified = target.lastModified()
        if (modified == cachedModified) return cachedDomains
        synchronized(lock) {
            val latest = target.lastModified()
            if (latest == cachedModified) return cachedDomains
            cachedDomains = if (target.isFile && target.length() <= MAX_BYTES) {
                runCatching { target.readLines(Charsets.UTF_8).flatMap { parseLine(it) }.toSet() }.getOrDefault(emptySet())
            } else emptySet()
            cachedModified = latest
            return cachedDomains
        }
    }

    private fun file(context: Context) = File(context.filesDir, FILE_NAME)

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
