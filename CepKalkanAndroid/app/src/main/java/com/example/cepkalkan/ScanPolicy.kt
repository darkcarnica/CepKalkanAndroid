package com.example.cepkalkan

enum class DeviceScanMode { QUICK, DEEP }

/**
 * File selection policy for the fast scan.
 *
 * Quick mode fully hashes executable/installable formats, archives and common
 * active/document formats. Other files are checked by a short content header.
 * Deep mode fully hashes every accessible file.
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

    fun shouldHash(mode: DeviceScanMode, extension: String): Boolean =
        mode == DeviceScanMode.DEEP ||
            extension.lowercase(java.util.Locale.ROOT) in quickHashExtensions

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


/** Alert for confirmed hash matches and meaningful YARA/APK review findings, not mere file extensions. */
internal object ScanNotificationPolicy {
    fun shouldNotify(knownHashMatches: Int, suspiciousApks: Int, yaraMatches: Int): Boolean =
        knownHashMatches > 0 || suspiciousApks > 0 || yaraMatches > 0
}
