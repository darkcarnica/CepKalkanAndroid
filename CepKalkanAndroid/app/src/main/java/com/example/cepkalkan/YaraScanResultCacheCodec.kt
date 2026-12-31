package com.example.cepkalkan

/**
 * Small, versioned and deterministic representation for persisted raw YARA-X results.
 *
 * Fields are UTF-8 hex encoded so file names, rule names and diagnostic text cannot
 * alter record boundaries. Unknown or damaged payloads are treated as cache misses.
 */
internal object YaraScanResultCacheCodec {
    private const val HEADER = "CERI_YARA_CACHE_V2"
    private const val MAX_PAYLOAD_CHARS = 2_000_000

    fun encode(result: YaraScanResult): String = buildString {
        append(HEADER).append('\n')
        append("E|").append(encodeField(result.error)).append('\n')
        append("S|").append(encodeField(result.skippedReason)).append('\n')
        append("C|").append(if (result.coverageIncomplete) "1" else "0").append('\n')
        append("P|").append(if (result.cacheablePartial) "1" else "0").append('\n')
        append("A|").append(result.archiveEntriesScanned).append('\n')
        append("B|").append(result.contentBytesProcessed).append('\n')
        result.matches.forEach { match ->
            append("M|")
                .append(encodeField(match.ruleName)).append('|')
                .append(encodeField(match.severity)).append('|')
                .append(encodeField(match.sourceName)).append('\n')
        }
        result.knownHashMatches.forEach { match ->
            append("H|")
                .append(encodeField(match.entryName)).append('|')
                .append(encodeField(match.sha256)).append('\n')
        }
    }

    fun decode(payload: String): YaraScanResult? {
        if (payload.length > MAX_PAYLOAD_CHARS) return null
        val lines = payload.split('\n')
        if (lines.firstOrNull() != HEADER) return null

        var errorMessage: String? = null
        var skippedReason: String? = null
        var coverageIncomplete = false
        var sawError = false
        var sawSkipped = false
        var sawCoverage = false
        var cacheablePartial = false
        var sawPartial = false
        var archiveEntriesScanned = 0
        var sawArchiveEntries = false
        var contentBytesProcessed = 0L
        var sawContentBytes = false
        val matches = mutableListOf<YaraRuleMatch>()
        val knownHashMatches = mutableListOf<YaraEmbeddedHashMatch>()

        return runCatching {
            lines.drop(1).filter { it.isNotEmpty() }.forEach { line ->
                val fields = line.split('|')
                when (fields.firstOrNull()) {
                    "E" -> {
                        require(fields.size == 2 && !sawError)
                        errorMessage = decodeField(fields[1])
                        sawError = true
                    }
                    "S" -> {
                        require(fields.size == 2 && !sawSkipped)
                        skippedReason = decodeField(fields[1])
                        sawSkipped = true
                    }
                    "C" -> {
                        require(fields.size == 2 && !sawCoverage)
                        coverageIncomplete = when (fields[1]) {
                            "0" -> false
                            "1" -> true
                            else -> throw IllegalArgumentException("Invalid coverage flag")
                        }
                        sawCoverage = true
                    }
                    "P" -> {
                        require(fields.size == 2 && !sawPartial)
                        cacheablePartial = when (fields[1]) {
                            "0" -> false
                            "1" -> true
                            else -> throw IllegalArgumentException("Invalid partial-cache flag")
                        }
                        sawPartial = true
                    }
                    "A" -> {
                        require(fields.size == 2 && !sawArchiveEntries)
                        archiveEntriesScanned = fields[1].toIntOrNull()
                            ?: throw IllegalArgumentException("Invalid archive-entry count")
                        require(archiveEntriesScanned >= 0)
                        sawArchiveEntries = true
                    }
                    "B" -> {
                        require(fields.size == 2 && !sawContentBytes)
                        contentBytesProcessed = fields[1].toLongOrNull()
                            ?: throw IllegalArgumentException("Invalid processed-byte count")
                        require(contentBytesProcessed >= 0L)
                        sawContentBytes = true
                    }
                    "M" -> {
                        require(fields.size == 4)
                        val ruleName = decodeField(fields[1]) ?: throw IllegalArgumentException("Missing rule name")
                        val severity = decodeField(fields[2]) ?: throw IllegalArgumentException("Missing rule severity")
                        matches += YaraRuleMatch(ruleName, severity, decodeField(fields[3]))
                    }
                    "H" -> {
                        require(fields.size == 3)
                        val entryName = decodeField(fields[1]) ?: throw IllegalArgumentException("Missing entry name")
                        val sha256 = decodeField(fields[2]) ?: throw IllegalArgumentException("Missing embedded hash")
                        require(sha256.matches(Regex("[0-9a-fA-F]{64}")))
                        knownHashMatches += YaraEmbeddedHashMatch(entryName, sha256)
                    }
                    else -> throw IllegalArgumentException("Unknown YARA cache record")
                }
            }
            require(sawError && sawSkipped && sawCoverage && sawPartial)
            require(sawArchiveEntries && sawContentBytes)
            YaraScanResult(
                matches = matches,
                error = errorMessage,
                skippedReason = skippedReason,
                coverageIncomplete = coverageIncomplete,
                knownHashMatches = knownHashMatches,
                cacheablePartial = cacheablePartial,
                archiveEntriesScanned = archiveEntriesScanned,
                contentBytesProcessed = contentBytesProcessed
            )
        }.getOrNull()
    }

    fun isCacheable(result: YaraScanResult): Boolean {
        if (!result.error.isNullOrBlank()) return false
        if (result.archiveEntriesScanned < 0 || result.contentBytesProcessed < 0L) return false
        val complete = result.skippedReason.isNullOrBlank() && !result.coverageIncomplete
        val deterministicQuickPartial = result.coverageIncomplete &&
            result.cacheablePartial && !result.skippedReason.isNullOrBlank()
        return complete || deterministicQuickPartial
    }

    /** Avoid storing cache rows that cannot be decoded within the bounded payload limit. */
    fun encodeForCache(result: YaraScanResult): String? {
        if (!isCacheable(result)) return null
        return encode(result).takeIf { it.length <= MAX_PAYLOAD_CHARS }
    }

    private fun encodeField(value: String?): String {
        if (value == null) return "~"
        return value.toByteArray(Charsets.UTF_8).joinToString("") {
            "%02x".format(it.toInt() and 0xff)
        }
    }

    private fun decodeField(value: String): String? {
        if (value == "~") return null
        require(value.length % 2 == 0)
        val bytes = ByteArray(value.length / 2)
        for (index in bytes.indices) {
            val high = Character.digit(value[index * 2], 16)
            val low = Character.digit(value[index * 2 + 1], 16)
            require(high >= 0 && low >= 0)
            bytes[index] = ((high shl 4) or low).toByte()
        }
        return String(bytes, Charsets.UTF_8)
    }
}
