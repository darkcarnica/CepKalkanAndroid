package com.example.cepkalkan

import android.content.Context
import androidx.test.ext.junit.runners.AndroidJUnit4
import androidx.test.platform.app.InstrumentationRegistry
import org.junit.Assert.assertTrue
import org.junit.Test
import org.junit.runner.RunWith
import java.io.File
import java.io.FileOutputStream
import java.util.zip.ZipEntry
import java.util.zip.ZipOutputStream

@RunWith(AndroidJUnit4::class)
class YaraNativeEngineInstrumentedTest {
    private val context: Context
        get() = InstrumentationRegistry.getInstrumentation().targetContext

    @Test
    fun nativeYaraEngineLoadsAndMatchesHarmlessSelfTest() {
        val result = YaraNativeEngine.selfTest(context)
        assertTrue(result, result.contains("YARA-X motoru çalışıyor") && result.contains("16 Android yetenek-korelasyon kuralı doğrulandı"))
    }

    @Test
    fun installedSamePackageAndSignerApkIsExcludedFromGenericYaraMatches() {
        val apkPath = context.applicationInfo.sourceDir
        val result = YaraNativeEngine.scanFile(context, File(apkPath))
        assertTrue("An installed package's exact signer-matched APK copy should be excluded from generic YARA matches",
            result.skippedReason?.contains("kurulu aynı paketin imzasıyla birebir eşleşti") == true)
        assertTrue("Signer-matched installed APK must not emit duplicate generic YARA hits", result.matches.isEmpty())
    }

    @Test
    fun embeddedYaraRuleFilesAreNotScannedAsExecutablePayloads() {
        assertTrue(!YaraNativeEngine.shouldScanArchiveEntry(ZipEntry("assets/yara/ceri-default.yar")))
        assertTrue(!YaraNativeEngine.shouldScanArchiveEntry(ZipEntry("assets/custom/rules.yara")))
        assertTrue(YaraNativeEngine.shouldScanArchiveEntry(ZipEntry("assets/payload.bin")))
        assertTrue(YaraNativeEngine.shouldScanArchiveEntry(ZipEntry("classes.dex")))
    }

    @Test
    fun scansAndroidManifestInsideSyntheticApkArchive() {
        assertTrue("YARA-X rules failed to initialize", YaraNativeEngine.initialize(context))
        val apk = File.createTempFile("ceri-yara-", ".apk", context.cacheDir)
        try {
            ZipOutputStream(FileOutputStream(apk)).use { zip ->
                zip.putNextEntry(ZipEntry("AndroidManifest.xml"))
                zip.write(
                    (
                        "android.permission.SEND_SMS\n" +
                            "android.permission.READ_SMS\n" +
                            "android.permission.SYSTEM_ALERT_WINDOW\n" +
                            "android.permission.BIND_ACCESSIBILITY_SERVICE\n"
                        ).toByteArray(Charsets.US_ASCII)
                )
                zip.closeEntry()
            }
            val result = YaraNativeEngine.scanFile(context, apk)
            assertTrue("No YARA rule matched APK manifest: " + result.error, result.matches.any {
                it.ruleName == "Ceri_Android_SMS_Overlay_Accessibility_Combination" &&
                    it.sourceName == "AndroidManifest.xml"
            })
        } finally {
            apk.delete()
        }
    }
}
