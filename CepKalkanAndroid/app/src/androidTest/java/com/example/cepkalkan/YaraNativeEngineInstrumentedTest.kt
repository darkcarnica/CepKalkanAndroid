package com.example.cepkalkan

import android.content.Context
import androidx.test.ext.junit.runners.AndroidJUnit4
import androidx.test.platform.app.InstrumentationRegistry
import org.json.JSONObject
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.revengi.abhi.yarax.Compiler
import org.revengi.abhi.yarax.Rules
import org.revengi.abhi.yarax.Scanner
import org.junit.Test
import org.junit.runner.RunWith
import java.io.File
import java.io.FileOutputStream
import java.util.zip.ZipEntry
import java.util.zip.ZipFile
import java.util.zip.ZipOutputStream

@RunWith(AndroidJUnit4::class)
class YaraNativeEngineInstrumentedTest {
    private val context: Context
        get() = InstrumentationRegistry.getInstrumentation().targetContext

    @Test
    fun yaraDexModuleCompilesAndParsesInstalledClassesDex() {
        // Read a real DEX produced by the Android build, not a byte-pattern fixture.
        val dexBytes = ZipFile(context.applicationInfo.sourceDir).use { apk ->
            val entry = apk.getEntry("classes.dex")
                ?: throw AssertionError("The installed test APK does not contain classes.dex")
            apk.getInputStream(entry).use { it.readBytes() }
        }
        assertTrue("The installed classes.dex is unexpectedly small", dexBytes.size >= 112)

        val compiler = Compiler()
        var rules: Rules? = null
        var scanner: Scanner? = null
        try {
            val compileError = compiler.addSource(
                """
                import "dex"

                rule Ceri_Dex_Module_SelfTest {
                    condition:
                        dex.is_dex and
                        dex.header.file_size == filesize
                }
                """.trimIndent()
            )
            assertNull("YARA-X could not compile import \"dex\": $compileError", compileError)

            val compiledRules = compiler.build()
            rules = compiledRules
            val activeScanner = Scanner(compiledRules)
            scanner = activeScanner

            val dexResult = JSONObject(activeScanner.scanBytes(dexBytes))
            assertTrue(
                "The DEX module returned a scan error: ${dexResult.optString("error")}",
                !dexResult.has("error")
            )
            val matches = dexResult.optJSONArray("matches")
            assertTrue(
                "YARA-X DEX module did not recognize and parse the installed classes.dex",
                matches != null && (0 until matches.length()).any { index ->
                    matches.getJSONObject(index).optString("identifier") == "Ceri_Dex_Module_SelfTest"
                }
            )

            val nonDexResult = JSONObject(activeScanner.scanBytes("not a Dalvik executable".toByteArray(Charsets.US_ASCII)))
            assertTrue("The non-DEX control unexpectedly returned a scan error", !nonDexResult.has("error"))
            assertTrue(
                "The DEX module must not identify arbitrary bytes as a DEX file",
                nonDexResult.optJSONArray("matches")?.length() == 0
            )
        } finally {
            scanner?.close()
            rules?.close()
            compiler.close()
        }
    }

    @Test
    fun nativeYaraEngineLoadsAndMatchesHarmlessSelfTest() {
        val result = YaraNativeEngine.selfTest(context)
        assertTrue(result, result.contains("YARA-X motoru çalışıyor") && result.contains("16 Android yetenek-korelasyon kuralının tamamı review seviyesinde doğrulandı"))
    }

    @Test
    fun exactInstalledApkBytesSuppressOnlyLowConfidenceYaraMatches() {
        val apkPath = context.applicationInfo.sourceDir
        val result = YaraNativeEngine.scanFile(context, File(apkPath))
        assertTrue("YARA scan unexpectedly failed: ${result.error}", result.error == null)
        assertTrue(
            "An exact installed APK copy should not report generic review/test self-matches",
            result.matches.none {
                it.severity.equals("review", ignoreCase = true) ||
                    it.severity.equals("test", ignoreCase = true)
            }
        )
    }

    @Test
    fun archivePayloadsAreScannedButEmbeddedYaraRuleSourcesAreExcluded() {
        assertTrue(!YaraNativeEngine.shouldScanArchiveEntry(ZipEntry("assets/yara/ceri-default.yar")))
        assertTrue(!YaraNativeEngine.shouldScanArchiveEntry(ZipEntry("assets/custom/rules.yara")))
        assertTrue(YaraNativeEngine.shouldScanArchiveEntry(ZipEntry("assets/yara/payload.bin")))
        assertTrue(YaraNativeEngine.shouldScanArchiveEntry(ZipEntry("assets/payload.bin")))
        assertTrue(!YaraNativeEngine.shouldScanArchiveEntry(ZipEntry("assets/empty/").apply { method = ZipEntry.STORED; size = 0; crc = 0 }))
        assertTrue(YaraNativeEngine.shouldScanArchiveEntry(ZipEntry("classes.dex")))
        assertTrue(YaraNativeEngine.shouldScanArchiveEntry(ZipEntry("classes2.dex")))
        assertTrue(YaraNativeEngine.shouldScanArchiveEntry(ZipEntry("com/example/Feature.class")))
    }

    @Test
    fun ordinaryCameraMicrophoneAndLocationCapabilitiesDoNotMatchMalwareRules() {
        assertTrue("YARA-X rules failed to initialize", YaraNativeEngine.initialize(context))
        val candidate = File.createTempFile("ceri-benign-", ".dex", context.cacheDir)
        try {
            candidate.writeText(
                "android.permission.CAMERA\n" +
                    "android.permission.RECORD_AUDIO\n" +
                    "android.permission.ACCESS_FINE_LOCATION\n" +
                    "android.webkit.WebView\n" +
                    "setJavaScriptEnabled\n",
                Charsets.US_ASCII
            )
            val result = YaraNativeEngine.scanFile(context, candidate)
            assertTrue("YARA scan failed: ${result.error}", result.error == null)
            assertTrue(
                "Ordinary camera/microphone/location capability declarations must not trigger malware rules",
                result.matches.isEmpty()
            )
        } finally {
            candidate.delete()
        }
    }

    @Test
    fun ordinaryMessagingAppCapabilityCombinationRemainsReviewOnly() {
        assertTrue("YARA-X rules failed to initialize", YaraNativeEngine.initialize(context))
        val candidate = File.createTempFile("ceri-sms-client-", ".dex", context.cacheDir)
        try {
            candidate.writeText(
                "android.permission.RECEIVE_BOOT_COMPLETED\n" +
                    "android.permission.SEND_SMS\n" +
                    "android.app.Service\n",
                Charsets.US_ASCII
            )
            val result = YaraNativeEngine.scanFile(context, candidate)
            assertTrue("YARA scan failed: ${result.error}", result.error == null)
            val match = result.matches.firstOrNull {
                it.ruleName == "Ceri_Android_Boot_Persistence_Sms_Combination"
            }
            assertTrue("Expected the capability pattern to remain a review signal", match != null)
            assertTrue(
                "A messaging-app capability pattern must not become a high/critical verdict",
                match?.severity.equals("review", ignoreCase = true)
            )
        } finally {
            candidate.delete()
        }
    }

    @Test
    fun legitimateFeatureMarkersRemainClearOrReviewOnlyAcrossYaraRules() {
        assertTrue("YARA-X rules failed to initialize", YaraNativeEngine.initialize(context))
        val samples = listOf(
            Triple(
                "camera-mic-location",
                "android.permission.CAMERA\n" +
                    "android.permission.RECORD_AUDIO\n" +
                    "android.permission.ACCESS_FINE_LOCATION\n" +
                    "android.webkit.WebView\n" +
                    "setJavaScriptEnabled\n",
                null as String?
            ),
            Triple(
                "encrypted-documents",
                "javax/crypto/Cipher\n" +
                    "AES/GCM/NoPadding\n" +
                    "java/io/File;->delete\n" +
                    "java/io/File;->renameTo\n",
                null
            ),
            Triple(
                "notification-listener",
                "android.permission.BIND_NOTIFICATION_LISTENER_SERVICE\n" +
                    "android.service.notification.NotificationListenerService\n",
                null
            ),
            Triple(
                "dynamic-feature-network",
                "dalvik/system/DexClassLoader\n" +
                    "java/net/HttpURLConnection\n" +
                    "android.permission.INTERNET\n",
                "Ceri_Android_DynamicCode_Network_Combination"
            ),
            Triple(
                "launcher-boot-management",
                "android.permission.RECEIVE_BOOT_COMPLETED\n" +
                    "setComponentEnabledSetting\n" +
                    "android.intent.category.LAUNCHER\n" +
                    "android.intent.action.MAIN\n",
                "Ceri_Android_HiddenLauncher_BootPersistence_Combination"
            )
        )

        samples.forEach { (name, contents, expectedReviewRule) ->
            val candidate = File.createTempFile("ceri-benign-$name-", ".dex", context.cacheDir)
            try {
                candidate.writeText(contents, Charsets.US_ASCII)
                val result = YaraNativeEngine.scanFile(context, candidate)
                assertTrue("$name YARA scan failed: ${result.error}", result.error == null)
                assertTrue(
                    "$name must never produce a high/critical malware verdict",
                    result.matches.none {
                        it.severity.equals("high", ignoreCase = true) ||
                            it.severity.equals("critical", ignoreCase = true)
                    }
                )
                assertTrue(
                    "$name matches, when present, must remain review/test signals",
                    result.matches.all {
                        it.severity.equals("review", ignoreCase = true) ||
                            it.severity.equals("test", ignoreCase = true)
                    }
                )
                expectedReviewRule?.let { rule ->
                    assertTrue(
                        "$name should exercise the expected review-only capability rule",
                        result.matches.any {
                            it.ruleName == rule && it.severity.equals("review", ignoreCase = true)
                        }
                    )
                }
            } finally {
                candidate.delete()
            }
        }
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

    @Test
    fun scansNestedApkInsideZipAndReportsLeafYaraMatch() {
        assertTrue("YARA-X rules failed to initialize", YaraNativeEngine.initialize(context))
        val nestedApk = File.createTempFile("ceri-nested-", ".apk", context.cacheDir)
        val outerArchive = File.createTempFile("ceri-nested-container-", ".zip", context.cacheDir)
        try {
            ZipOutputStream(FileOutputStream(nestedApk)).use { apkZip ->
                apkZip.putNextEntry(ZipEntry("classes.dex"))
                apkZip.write(
                    (
                        "android.permission.RECEIVE_BOOT_COMPLETED\\n" +
                            "android.permission.SEND_SMS\\n" +
                            "android.app.Service\\n"
                    ).toByteArray(Charsets.US_ASCII)
                )
                apkZip.closeEntry()
            }
            ZipOutputStream(FileOutputStream(outerArchive)).use { outerZip ->
                outerZip.putNextEntry(ZipEntry("Ceri-test.apk"))
                nestedApk.inputStream().use { it.copyTo(outerZip) }
                outerZip.closeEntry()
            }

            val result = YaraNativeEngine.scanFile(context, outerArchive)
            assertTrue("Nested archive scan failed: ${result.error}", result.error == null)
            assertTrue(
                "The DEX inside a nested APK should still be scanned",
                result.matches.any {
                    it.ruleName == "Ceri_Android_Boot_Persistence_Sms_Combination" &&
                        it.sourceName == "classes.dex"
                }
            )
        } finally {
            nestedApk.delete()
            outerArchive.delete()
        }
    }

    @Test
    fun exactKnownHashInsideArchiveIsReportedEvenWhenOuterArchiveHashDiffers() {
        assertTrue("YARA-X rules failed to initialize", YaraNativeEngine.initialize(context))
        val payload = File.createTempFile("ceri-known-hash-", ".bin", context.cacheDir)
        val archive = File.createTempFile("ceri-known-hash-container-", ".zip", context.cacheDir)
        try {
            payload.writeText("synthetic confirmed-threat hash fixture", Charsets.US_ASCII)
            val expectedPayloadHash = sha256File(payload)
            ZipOutputStream(FileOutputStream(archive)).use { zip ->
                zip.putNextEntry(ZipEntry("payload.bin"))
                payload.inputStream().use { it.copyTo(zip) }
                zip.closeEntry()
            }

            val result = YaraNativeEngine.scanFile(
                context,
                archive,
                knownHashes = setOf(expectedPayloadHash)
            )
            assertTrue("Archive scan failed: ${result.error}", result.error == null)
            assertTrue(
                "Exact SHA-256 of an embedded payload must be surfaced independently of the container hash",
                result.knownHashMatches.any {
                    it.entryName == "payload.bin" && it.sha256 == expectedPayloadHash
                }
            )
        } finally {
            payload.delete()
            archive.delete()
        }
    }

}
