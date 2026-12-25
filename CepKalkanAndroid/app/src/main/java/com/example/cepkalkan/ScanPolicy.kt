package com.example.cepkalkan

enum class DeviceScanMode { QUICK, DEEP }

/**
 * QUICK mode focuses on installable/executable files and user-risk areas.
 * It does not spend time walking large photo, video and music libraries.
 */
internal object ScanPolicy {
    private val quickHashExtensions = setOf(
        ".apk", ".apks", ".xapk", ".dex", ".jar", ".sh", ".js",
        ".exe", ".dll", ".bat", ".cmd", ".ps1", ".vbs", ".vbe", ".hta",
        ".so", ".bin", ".com", ".scr", ".pif", ".msi", ".msp", ".appx", ".msix",
        ".zip", ".rar", ".7z", ".tar", ".gz", ".tgz", ".bz2", ".xz", ".cab", ".iso",
        ".doc", ".docx", ".docm", ".xls", ".xlsx", ".xlsm", ".ppt", ".pptx", ".pptm",
        ".pdf", ".rtf", ".odt", ".ods", ".odp", ".html", ".htm", ".svg", ".xml"
    )

    private val quickPriorityFolders = listOf("Download", "Documents", "Android/media")
    private val deepPriorityFolders = listOf(
        "Download", "Documents", "Android/media", "Pictures", "DCIM", "Movies", "Music"
    )
    private val quickExcludedDirectoryNames = setOf(
        "dcim", "pictures", "movies", "music", "podcasts", "recordings",
        "thumbnails", ".thumbnails"
    )

    fun priorityFolders(mode: DeviceScanMode): List<String> =
        if (mode == DeviceScanMode.QUICK) quickPriorityFolders else deepPriorityFolders

    fun shouldDescendInto(mode: DeviceScanMode, directoryName: String): Boolean =
        mode == DeviceScanMode.DEEP ||
            directoryName.lowercase(java.util.Locale.ROOT) !in quickExcludedDirectoryNames

    fun shouldHash(mode: DeviceScanMode, extension: String): Boolean =
        mode == DeviceScanMode.DEEP ||
            extension.lowercase(java.util.Locale.ROOT) in quickHashExtensions

    /**
     * Reuse a complete hash in either scan mode only for at most 24 hours.
     * With 12-hour deep scans this forces a full re-hash at least every other run.
     */
    const val HASH_CACHE_REVALIDATION_INTERVAL_MS = 24L * 60L * 60L * 1000L

    fun isHashCacheEntryFresh(verifiedAtMillis: Long, nowMillis: Long): Boolean =
        verifiedAtMillis > 0L &&
            nowMillis >= verifiedAtMillis &&
            nowMillis - verifiedAtMillis < HASH_CACHE_REVALIDATION_INTERVAL_MS

    fun requiresFullHashFromHeader(bytes: ByteArray, count: Int = bytes.size): Boolean {
        if (count >= 4 &&
            bytes[0] == 0x7f.toByte() && bytes[1] == 'E'.code.toByte() &&
            bytes[2] == 'L'.code.toByte() && bytes[3] == 'F'.code.toByte()
        ) return true
        if (count >= 4 &&
            bytes[0] == 'd'.code.toByte() && bytes[1] == 'e'.code.toByte() &&
            bytes[2] == 'x'.code.toByte() && bytes[3] == 10.toByte()
        ) return true
        if (count >= 2 && bytes[0] == 'M'.code.toByte() && bytes[1] == 'Z'.code.toByte()) return true
        if (count >= 2 && bytes[0] == '#'.code.toByte() && bytes[1] == '!'.code.toByte()) return true
        if (count >= 4 && bytes[0] == 'P'.code.toByte() &&
            bytes[1] == 'K'.code.toByte() &&
            ((bytes[2] == 3.toByte() && bytes[3] == 4.toByte()) ||
             (bytes[2] == 5.toByte() && bytes[3] == 6.toByte()) ||
             (bytes[2] == 7.toByte() && bytes[3] == 8.toByte()))
        ) return true
        return count >= 4 &&
            bytes[0] == 0xD0.toByte() && bytes[1] == 0xCF.toByte() &&
            bytes[2] == 0x11.toByte() && bytes[3] == 0xE0.toByte()
    }
}

/** Consumer alerts are reserved for exact hash matches in the validated threat set. */
internal object ScanNotificationPolicy {
    fun shouldNotify(knownHashMatches: Int, suspiciousApks: Int = 0, yaraMatches: Int = 0): Boolean =
        knownHashMatches > 0
}
