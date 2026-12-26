package com.example.cepkalkan

import java.util.zip.ZipEntry
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Test

class YaraArchiveScanPolicyTest {
    @Test
    fun deepScanKeepsMediaAndResourceEntriesInScope() {
        assertTrue(YaraNativeEngine.shouldScanArchiveEntry(ZipEntry("res/drawable/icon.png")))
        assertTrue(YaraNativeEngine.shouldScanArchiveEntry(ZipEntry("assets/audio/notice.ogg")))
        assertTrue(YaraNativeEngine.shouldScanArchiveEntry(ZipEntry("resources.arsc")))
    }

    @Test
    fun lowResourceQuickScanSkipsOnlyExplicitStaticResourceTypes() {
        listOf(
            "res/drawable/icon.png",
            "assets/audio/notice.ogg",
            "resources.arsc"
        ).forEach { name ->
            assertFalse(
                YaraNativeEngine.shouldScanArchiveEntry(
                    ZipEntry(name),
                    lowResourceQuickMode = true
                )
            )
        }

        listOf(
            "AndroidManifest.xml",
            "classes.dex",
            "lib/arm64-v8a/libpayload.so",
            "assets/payload.bin",
            "assets/update.js",
            "res/raw/nested.zip",
            "assets/extensionless"
        ).forEach { name ->
            assertTrue(
                "QUICK must retain executable, code, manifest, archive and unknown entries: $name",
                YaraNativeEngine.shouldScanArchiveEntry(
                    ZipEntry(name),
                    lowResourceQuickMode = true
                )
            )
        }
    }

    @Test
    fun bundledRuleSourcesStayExcludedFromPayloadScanning() {
        assertFalse(YaraNativeEngine.shouldScanArchiveEntry(ZipEntry("rules/ceri.yar")))
        assertFalse(
            YaraNativeEngine.shouldScanArchiveEntry(
                ZipEntry("rules/ceri.yara"),
                lowResourceQuickMode = true
            )
        )
    }
}
