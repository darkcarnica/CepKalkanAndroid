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
internal data class CachedFileHash(
    val sha256: String,
    val verifiedAtMillis: Long
)

internal class ScanHashCache(context: Context) : Closeable {
    private val databaseFile = File(context.filesDir, DATABASE_NAME)
    private val legacyFile = File(context.filesDir, LEGACY_FILE_NAME)
    private val database: SQLiteDatabase
    private val lookup: SQLiteStatement
    private val upsert: SQLiteStatement
    private val yaraLookup: SQLiteStatement
    private val yaraUpsert: SQLiteStatement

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
                sha256 TEXT NOT NULL,
                verified_at_ms INTEGER NOT NULL DEFAULT 0
            ) WITHOUT ROWID
            """.trimIndent()
        )

        database.execSQL(
            """
            CREATE TABLE IF NOT EXISTS yara_results (
                path_key TEXT PRIMARY KEY NOT NULL,
                fingerprint TEXT NOT NULL,
                sha256 TEXT NOT NULL,
                rules_fingerprint TEXT NOT NULL,
                engine_version TEXT NOT NULL,
                known_hash_fingerprint TEXT NOT NULL,
                package_context TEXT NOT NULL,
                result_payload TEXT NOT NULL
            ) WITHOUT ROWID
            """.trimIndent()
        )

        ensureVerificationTimestampColumn()
        migrateLegacyProperties()

        lookup = database.compileStatement(
            "SELECT COALESCE((SELECT sha256 || '|' || CAST(verified_at_ms AS TEXT) FROM file_hashes WHERE path_key = ? AND fingerprint = ?), '')"
        )
        upsert = database.compileStatement(
            "INSERT OR REPLACE INTO file_hashes(path_key, fingerprint, sha256, verified_at_ms) VALUES(?, ?, ?, ?)"
        )
        yaraLookup = database.compileStatement(
            "SELECT result_payload FROM yara_results WHERE path_key = ? AND fingerprint = ? AND sha256 = ? AND rules_fingerprint = ? AND engine_version = ? AND known_hash_fingerprint = ? AND package_context = ?"
        )
        yaraUpsert = database.compileStatement(
            "INSERT OR REPLACE INTO yara_results(path_key, fingerprint, sha256, rules_fingerprint, engine_version, known_hash_fingerprint, package_context, result_payload) VALUES(?, ?, ?, ?, ?, ?, ?, ?)"
        )
    }

    /** Returns the hash and the time it was last confirmed by a complete file read. */
    @Synchronized
    fun get(pathKey: String, fingerprint: String): CachedFileHash? {
        lookup.clearBindings()
        lookup.bindString(1, pathKey)
        lookup.bindString(2, fingerprint)
        val encoded = runCatching { lookup.simpleQueryForString() }.getOrNull()
            ?.takeIf { it.isNotBlank() } ?: return null
        val separator = encoded.lastIndexOf('|')
        if (separator != 64) return null
        val hash = encoded.substring(0, separator)
        if (!hash.matches(SHA256_PATTERN)) return null
        val verifiedAtMillis = encoded.substring(separator + 1).toLongOrNull() ?: return null
        return CachedFileHash(hash, verifiedAtMillis)
    }

    /** Reuse only a complete raw YARA result whose file, rule set, engine, threat list and package context match. */
    @Synchronized
    fun getYaraResult(
        pathKey: String,
        fingerprint: String,
        sha256: String,
        rulesFingerprint: String,
        engineVersion: String,
        knownHashFingerprint: String,
        packageContext: String
    ): YaraScanResult? {
        if (!sha256.matches(SHA256_PATTERN)) return null
        yaraLookup.clearBindings()
        yaraLookup.bindString(1, pathKey)
        yaraLookup.bindString(2, fingerprint)
        yaraLookup.bindString(3, sha256)
        yaraLookup.bindString(4, rulesFingerprint)
        yaraLookup.bindString(5, engineVersion)
        yaraLookup.bindString(6, knownHashFingerprint)
        yaraLookup.bindString(7, packageContext)
        val payload = runCatching { yaraLookup.simpleQueryForString() }.getOrNull() ?: return null
        return YaraScanResultCacheCodec.decode(payload)
            ?.takeIf(YaraScanResultCacheCodec::isCacheable)
    }

    /** Persist raw results only after the caller verifies that the file fingerprint stayed unchanged. */
    @Synchronized
    fun putYaraResult(
        pathKey: String,
        fingerprint: String,
        sha256: String,
        rulesFingerprint: String,
        engineVersion: String,
        knownHashFingerprint: String,
        packageContext: String,
        result: YaraScanResult
    ) {
        if (!sha256.matches(SHA256_PATTERN)) return
        val payload = YaraScanResultCacheCodec.encodeForCache(result) ?: return
        yaraUpsert.clearBindings()
        yaraUpsert.bindString(1, pathKey)
        yaraUpsert.bindString(2, fingerprint)
        yaraUpsert.bindString(3, sha256)
        yaraUpsert.bindString(4, rulesFingerprint)
        yaraUpsert.bindString(5, engineVersion)
        yaraUpsert.bindString(6, knownHashFingerprint)
        yaraUpsert.bindString(7, packageContext)
        yaraUpsert.bindString(8, payload)
        yaraUpsert.executeInsert()
    }

    /** Add or refresh a hash after a complete read. Writes use small bounded batches. */
    @Synchronized
    fun put(
        pathKey: String,
        fingerprint: String,
        sha256: String,
        verifiedAtMillis: Long = System.currentTimeMillis()
    ) {
        if (!sha256.matches(SHA256_PATTERN) || verifiedAtMillis <= 0L) return
        if (!transactionOpen) beginWriteTransaction()
        upsert.clearBindings()
        upsert.bindString(1, pathKey)
        upsert.bindString(2, fingerprint)
        upsert.bindString(3, sha256)
        upsert.bindLong(4, verifiedAtMillis)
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
            yaraLookup.close()
            yaraUpsert.close()
            database.close()
        }
    }

    /**
     * Upgrade cache databases created before verification timestamps existed.
     * Existing rows receive timestamp 0 and are fully re-hashed before reuse.
     */
    private fun ensureVerificationTimestampColumn() {
        val hasColumn = database.rawQuery("PRAGMA table_info(file_hashes)", null).use { cursor ->
            val nameIndex = cursor.getColumnIndexOrThrow("name")
            var found = false
            while (cursor.moveToNext()) {
                if (cursor.getString(nameIndex) == "verified_at_ms") {
                    found = true
                    break
                }
            }
            found
        }
        if (!hasColumn) {
            database.execSQL(
                "ALTER TABLE file_hashes ADD COLUMN verified_at_ms INTEGER NOT NULL DEFAULT 0"
            )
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
            "INSERT OR REPLACE INTO file_hashes(path_key, fingerprint, sha256, verified_at_ms) VALUES(?, ?, ?, ?)"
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
                // Legacy cache entries have no trustworthy verification timestamp.
                // Keep them stale so their first use performs a complete re-hash.
                insert.bindLong(4, 0L)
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
