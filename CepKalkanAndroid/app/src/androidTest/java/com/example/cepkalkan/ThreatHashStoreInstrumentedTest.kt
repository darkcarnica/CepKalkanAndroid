package com.example.cepkalkan

import android.content.Context
import android.content.ContextWrapper
import androidx.test.ext.junit.runners.AndroidJUnit4
import androidx.test.platform.app.InstrumentationRegistry
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Test
import org.junit.runner.RunWith
import java.io.File
import java.text.SimpleDateFormat
import java.util.Date
import java.util.Locale
import java.util.TimeZone

@RunWith(AndroidJUnit4::class)
class ThreatHashStoreInstrumentedTest {
    private val baseContext: Context
        get() = InstrumentationRegistry.getInstrumentation().targetContext

    private fun isolatedContext(): Pair<Context, File> {
        val directory = File(baseContext.cacheDir, "threat-hash-test-" + System.nanoTime())
        check(directory.mkdirs())
        val wrapped = object : ContextWrapper(baseContext) {
            override fun getFilesDir(): File = directory
        }
        return wrapped to directory
    }

    private fun feed(count: Int, generatedAt: Date = Date(), extraLine: String? = null): String {
        val generated = SimpleDateFormat("yyyy-MM-dd'T'HH:mm:ss'Z'", Locale.US).apply {
            timeZone = TimeZone.getTimeZone("UTC")
        }.format(generatedAt)
        return buildString {
            appendLine("# ThreatCluster generic hash IOC feed")
            appendLine("# Generated: $generated UTC")
            repeat(count) { index ->
                appendLine(index.toLong().plus(1).toString(16).padStart(64, '0'))
            }
            extraLine?.let { appendLine(it) }
        }
    }

    private fun androidApkFeed(count: Int, generatedAt: Date = Date()): String {
        val generated = SimpleDateFormat("yyyy-MM-dd'T'HH:mm:ss'Z'", Locale.US).apply {
            timeZone = TimeZone.getTimeZone("UTC")
        }.format(generatedAt)
        return buildString {
            appendLine("# Ceri Android APK threat SHA-256 database")
            appendLine("# Source: MalwareBazaar Community API (abuse.ch)")
            appendLine("# Scope: exact file_type=apk records first seen within the last 14 days")
            appendLine("# Generated: $generated")
            repeat(count) { index ->
                appendLine((index + 1000L).toString(16).padStart(64, '0'))
            }
        }
    }

    @Test
    fun confirmedThreatLoaderExcludesGenericIocFeedButIncludesManualAndAndroidApkHashes() {
        val (context, directory) = isolatedContext()
        try {
            val manual = "ab".repeat(32)
            ThreatHashStore.replace(context.filesDir, "$manual\n")
            ThreatHashStore.replaceOnline(context.filesDir, feed(60))
            ThreatHashStore.replaceAndroidApkOnline(context.filesDir, androidApkFeed(12))

            val confirmed = ThreatHashStore.loadForThreatDetection(context.filesDir)
            assertTrue(confirmed.contains(manual))
            assertTrue(confirmed.contains(1000L.toString(16).padStart(64, '0')))
            assertFalse(confirmed.contains("1".padStart(64, '0')))
            assertTrue(ThreatHashStore.load(context.filesDir).contains("1".padStart(64, '0')))
        } finally {
            directory.deleteRecursively()
        }
    }

    @Test
    fun acceptsPublishedMalwareBazaarApkFeedScopeMarker() {
        val (context, directory) = isolatedContext()
        try {
            val publishedFeed = androidApkFeed(12)
            assertTrue(publishedFeed.lineSequence().any {
                it.trim() == "# Scope: exact file_type=apk records first seen within the last 14 days"
            })

            val imported = ThreatHashStore.replaceAndroidApkOnline(context.filesDir, publishedFeed)
            assertEquals(12, imported)
            assertTrue(ThreatHashStore.loadForThreatDetection(context.filesDir).contains(
                1000L.toString(16).padStart(64, '0')
            ))
        } finally {
            directory.deleteRecursively()
        }
    }

    @Test
    fun malformedOrStaleAndroidApkFeedCannotReplaceLastKnownGoodDatabase() {
        val (context, directory) = isolatedContext()
        try {
            ThreatHashStore.replaceAndroidApkOnline(context.filesDir, androidApkFeed(12))
            val original = ThreatHashStore.loadForThreatDetection(context.filesDir)
            val staleDate = SimpleDateFormat("yyyy-MM-dd'T'HH:mm:ss'Z'", Locale.US).apply {
                timeZone = TimeZone.getTimeZone("UTC")
            }.parse("2026-01-01T00:00:00Z")!!
            try {
                ThreatHashStore.replaceAndroidApkOnline(context.filesDir, androidApkFeed(12, staleDate))
                throw AssertionError("Stale Android APK feed must be rejected")
            } catch (_: IllegalArgumentException) {
            }
            try {
                ThreatHashStore.replaceAndroidApkOnline(
                    context.filesDir,
                    androidApkFeed(12).replace(
                        "# Source: MalwareBazaar Community API (abuse.ch)",
                        "# Source: unknown source"
                    )
                )
                throw AssertionError("Untrusted source marker must be rejected")
            } catch (_: IllegalArgumentException) {
            }
            assertEquals(original, ThreatHashStore.loadForThreatDetection(context.filesDir))
        } finally {
            directory.deleteRecursively()
        }
    }

    @Test
    fun validRefreshKeepsManualHashesAndImportsUniqueSha256Only() {
        val (context, directory) = isolatedContext()
        try {
            val manual = "ef".repeat(32)
            ThreatHashStore.replace(context.filesDir, "$manual\n")
            val text = feed(60, extraLine = "aa".repeat(16)) // MD5 row is accepted but not imported.
            val count = ThreatHashStore.replaceOnline(context.filesDir, text)
            assertEquals(60, count)
            assertTrue(ThreatHashStore.load(context.filesDir).contains(manual))
            assertTrue(ThreatHashStore.load(context.filesDir).contains("1".padStart(64, '0')))
        } finally {
            directory.deleteRecursively()
        }
    }

    @Test
    fun staleOrMalformedRefreshNeverReplacesLastKnownGoodHashList() {
        val (context, directory) = isolatedContext()
        try {
            ThreatHashStore.replaceOnline(context.filesDir, feed(60))
            val original = ThreatHashStore.load(context.filesDir)
            val staleDate = SimpleDateFormat("yyyy-MM-dd'T'HH:mm:ss'Z'", Locale.US).apply {
                timeZone = TimeZone.getTimeZone("UTC")
            }.parse("2026-01-01T00:00:00Z")!!
            val stale = feed(60, staleDate)
            try {
                ThreatHashStore.replaceOnline(context.filesDir, stale)
                throw AssertionError("Stale feed must be rejected")
            } catch (_: IllegalArgumentException) {
            }
            try {
                ThreatHashStore.replaceOnline(context.filesDir, feed(60, extraLine = "not-a-valid-hash"))
                throw AssertionError("Malformed feed must be rejected")
            } catch (_: IllegalArgumentException) {
            }
            assertEquals(original, ThreatHashStore.load(context.filesDir))
        } finally {
            directory.deleteRecursively()
        }
    }

    @Test
    fun trailingGarbageInTimestampIsRejectedAndPreservesLastKnownGoodFeed() {
        val (context, directory) = isolatedContext()
        try {
            val valid = feed(60)
            ThreatHashStore.replaceOnline(context.filesDir, valid)
            val original = ThreatHashStore.load(context.filesDir)
            val generatedLine = valid.lineSequence().first { it.startsWith("# Generated:") }
            val generatedText = generatedLine.substringAfter(':').trim().removeSuffix(" UTC").trim()
            val malformed = valid.replace(
                generatedLine,
                "# Generated: ${generatedText} trailing-data UTC"
            )
            try {
                ThreatHashStore.replaceOnline(context.filesDir, malformed)
                throw AssertionError("Trailing timestamp data must be rejected")
            } catch (_: IllegalArgumentException) {
            }
            assertEquals(original, ThreatHashStore.load(context.filesDir))
        } finally {
            directory.deleteRecursively()
        }
    }

    @Test
    fun undersizedFeedIsRejectedInsteadOfReplacingKnownGoodData() {
        val (context, directory) = isolatedContext()
        try {
            ThreatHashStore.replaceOnline(context.filesDir, feed(60))
            val original = ThreatHashStore.load(context.filesDir)
            try {
                ThreatHashStore.replaceOnline(context.filesDir, feed(10))
                throw AssertionError("Undersized feed must be rejected")
            } catch (_: IllegalArgumentException) {
            }
            assertEquals(original, ThreatHashStore.load(context.filesDir))
        } finally {
            directory.deleteRecursively()
        }
    }

    @Test
    fun manualAndOnlineHashFilesRemainSeparate() {
        val (context, directory) = isolatedContext()
        try {
            val manual = "aa".repeat(32)
            ThreatHashStore.replace(context.filesDir, "$manual\n")
            ThreatHashStore.replaceOnline(context.filesDir, feed(60))
            assertTrue(ThreatHashStore.file(context.filesDir).isFile)
            assertTrue(ThreatHashStore.load(context.filesDir).contains(manual))
            assertFalse(ThreatHashStore.load(context.filesDir).isEmpty())
        } finally {
            directory.deleteRecursively()
        }
    }
}
