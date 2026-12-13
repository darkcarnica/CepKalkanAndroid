package com.example.cepkalkan

import android.content.Context
import android.content.ContextWrapper
import androidx.test.ext.junit.runners.AndroidJUnit4
import androidx.test.platform.app.InstrumentationRegistry
import org.junit.Assert.assertEquals
import org.junit.Assert.assertTrue
import org.junit.Test
import org.junit.runner.RunWith
import java.io.File
import java.text.SimpleDateFormat
import java.util.Date
import java.util.Locale
import java.util.TimeZone

@RunWith(AndroidJUnit4::class)
class DomainBlocklistFeedInstrumentedTest {
    private val baseContext: Context
        get() = InstrumentationRegistry.getInstrumentation().targetContext

    private fun isolatedContext(): Pair<Context, File> {
        val directory = File(baseContext.cacheDir, "domain-feed-test-" + System.nanoTime())
        check(directory.mkdirs())
        val wrapped = object : ContextWrapper(baseContext) {
            override fun getFilesDir(): File = directory
        }
        return wrapped to directory
    }

    private fun freshFeed(count: Int): String {
        val generated = SimpleDateFormat("yyyy-MM-dd'T'HH:mm:ss'Z'", Locale.US).apply {
            timeZone = TimeZone.getTimeZone("UTC")
        }.format(Date())
        return buildString {
            appendLine("# ThreatCluster public IOC feed")
            appendLine("# Generated: $generated UTC")
            appendLine("# High-confidence malicious domains from the last 30 days.")
            repeat(count) { appendLine("bad-$it.example-test") }
        }
    }

    @Test
    fun onlineRefreshPreservesManualDomainsAndBlocksSubdomains() {
        val (context, directory) = isolatedContext()
        try {
            DomainBlocklist.replace(context, "manual-block.example-test\n")
            val count = DomainBlocklist.replaceOnline(context, freshFeed(60))
            assertEquals(60, count)
            assertTrue(DomainBlocklist.isDomainBlocked(context, "manual-block.example-test"))
            assertTrue(DomainBlocklist.isDomainBlocked(context, "cdn.bad-12.example-test"))
            assertEquals(61, DomainBlocklist.count(context))
        } finally {
            directory.deleteRecursively()
        }
    }

    @Test
    fun staleFeedDoesNotReplacePreviousOnlineList() {
        val (context, directory) = isolatedContext()
        try {
            DomainBlocklist.replaceOnline(context, freshFeed(60))
            val oldFeed = freshFeed(60).replace(
                Regex("""# Generated: .* UTC"""),
                "# Generated: 2026-10-01T00:00:00Z UTC"
            )
            try {
                DomainBlocklist.replaceOnline(context, oldFeed)
                throw AssertionError("A stale feed should be rejected")
            } catch (_: IllegalArgumentException) {
            }
            assertTrue(DomainBlocklist.isDomainBlocked(context, "bad-1.example-test"))
        } finally {
            directory.deleteRecursively()
        }
    }
}
