package com.example.cepkalkan

import android.content.Context
import android.database.sqlite.SQLiteDatabase
import android.database.sqlite.SQLiteStatement
import java.io.Closeable
import java.io.File
import java.io.FileInputStream
import java.util.Properties

/**
 * Durable SHA-256 cache for device scans.
 *
 * The previous Properties file had a 100,000-entry / 16 MiB ceiling. On large
 * phones it could silently be discarded once it grew beyond that ceiling,
 * forcing every later scan to read the entire device again. SQLite provides
 * indexed lookups and incremental writes without serializing the whole cache.
 */
internal class ScanHashCache(context: Context) : Closeable {
    private val databaseFile = File(context.filesDir, DATABASE_NAME)
    private val legacyFile = File(context.filesDir, LEGACY_FILE_NAME)
    private val database: SQLiteDatabase
    private val lookup: SQLiteStatement
    private val upsert: SQLiteStatement

    private var pendingWrites = 0
    private var transactionOpen = false

    init {
        database = SQLiteDatabase.openOrCreateDatabase(databaseFile.absolutePath, null)
        database.enableWriteAheadLogging()
        database.execSQL("PRAGMA synchronous=NORMAL")
        database.execSQL(
            """
            CREATE TABLE IF NOT EXISTS file_hashes (
                path_key TEXT PRIMARY KEY NOT NULL,
                fingerprint TEXT NOT NULL,
                sha256 TEXT NOT NULL
            ) WITHOUT ROWID
            """.trimIndent()
        )

        migrateLegacyProperties()

        lookup = database.compileStatement(
            "SELECT COALESCE((SELECT sha256 FROM file_hashes WHERE path_key = ? AND fingerprint = ?), '')"
        )
        upsert = database.compileStatement(
            "INSERT OR REPLACE INTO file_hashes(path_key, fingerprint, sha256) VALUES(?, ?, ?)"
        )
    }

    /** Returns a verified hash only when the complete file fingerprint matches. */
    @Synchronized
    fun get(pathKey: String, fingerprint: String): String? {
        lookup.clearBindings()
        lookup.bindString(1, pathKey)
        lookup.bindString(2, fingerprint)
        return lookup.simpleQueryForString().takeIf { it.length == 64 }
    }

    /** Add or refresh a hash. Writes are committed in small bounded batches. */
    @Synchronized
    fun put(pathKey: String, fingerprint: String, sha256: String) {
        if (!sha256.matches(SHA256_PATTERN)) return
        if (!transactionOpen) beginWriteTransaction()
        upsert.clearBindings()
        upsert.bindString(1, pathKey)
        upsert.bindString(2, fingerprint)
        upsert.bindString(3, sha256)
        upsert.executeInsert()
        pendingWrites++
        if (pendingWrites >= WRITE_BATCH_SIZE) commitBatch()
    }

    @Synchronized
    override fun close() {
        try {
            if (transactionOpen) {
                database.setTransactionSuccessful()
                database.endTransaction()
                transactionOpen = false
            }
        } finally {
            lookup.close()
            upsert.close()
            database.close()
        }
    }

    private fun beginWriteTransaction() {
        database.beginTransaction()
        transactionOpen = true
        pendingWrites = 0
    }

    private fun commitBatch() {
        if (transactionOpen) {
            database.setTransactionSuccessful()
            database.endTransaction()
            transactionOpen = false
            pendingWrites = 0
        }
    }

    /**
     * Import the old cache exactly once. Keep the source file until the SQLite
     * transaction commits, so an interrupted migration can be safely retried.
     */
    private fun migrateLegacyProperties() {
        if (!legacyFile.isFile || legacyFile.length() !in 1..MAX_LEGACY_BYTES) return

        val alreadyHasRows = database.rawQuery(
            "SELECT 1 FROM file_hashes LIMIT 1",
            null
        ).use { it.moveToFirst() }
        if (alreadyHasRows) {
            legacyFile.delete()
            return
        }

        val properties = Properties()
        try {
            FileInputStream(legacyFile).use { properties.load(it) }
        } catch (_: Exception) {
            return
        }

        val insert = database.compileStatement(
            "INSERT OR REPLACE INTO file_hashes(path_key, fingerprint, sha256) VALUES(?, ?, ?)"
        )
        var transactionStarted = false
        try {
            database.beginTransaction()
            transactionStarted = true
            for ((rawKey, rawValue) in properties) {
                val key = rawKey as? String ?: continue
                val value = rawValue as? String ?: continue
                if (key.length != 64 || !key.matches(SHA256_PATTERN)) continue
                val separator = value.lastIndexOf('|')
                if (separator <= 0) continue
                val fingerprint = value.substring(0, separator)
                val hash = value.substring(separator + 1)
                if (fingerprint.isBlank() || !hash.matches(SHA256_PATTERN)) continue

                insert.clearBindings()
                insert.bindString(1, key)
                insert.bindString(2, fingerprint)
                insert.bindString(3, hash)
                insert.executeInsert()
            }
            database.setTransactionSuccessful()
        } catch (_: Exception) {
            // Leave the legacy cache untouched; migration can be retried later.
            return
        } finally {
            if (transactionStarted) database.endTransaction()
            insert.close()
        }

        // An empty legacy file is still safe to remove after successful import.
        legacyFile.delete()
    }

    companion object {
        private const val DATABASE_NAME = "ceri_scan_hash_cache.db"
        private const val LEGACY_FILE_NAME = "ceri_scan_hash_cache.properties"
        private const val MAX_LEGACY_BYTES = 16L * 1024L * 1024L
        private const val WRITE_BATCH_SIZE = 2_048
        private val SHA256_PATTERN = Regex("[0-9a-f]{64}")
    }
}
