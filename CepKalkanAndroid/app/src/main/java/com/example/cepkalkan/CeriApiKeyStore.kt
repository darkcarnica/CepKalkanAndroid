package com.example.cepkalkan

import android.content.Context
import android.security.keystore.KeyGenParameterSpec
import android.security.keystore.KeyProperties
import android.util.Base64
import java.security.KeyStore
import javax.crypto.Cipher
import javax.crypto.KeyGenerator
import javax.crypto.SecretKey
import javax.crypto.spec.GCMParameterSpec

/**
 * Stores the user's Çeri cloud API key encrypted at rest.
 *
 * The AES key is generated and retained by Android Keystore. The API key itself
 * is never included in source code, BuildConfig, resources, or APK assets.
 */
internal object CeriApiKeyStore {
    private const val ANDROID_KEYSTORE = "AndroidKeyStore"
    private const val KEY_ALIAS = "ceri_bilge_cloud_api_key_aes_gcm_v1"
    private const val PREFS_NAME = "ceri_cloud_credentials"
    private const val PREF_CIPHERTEXT = "api_key_ciphertext"
    private const val PREF_IV = "api_key_iv"
    private const val TRANSFORMATION = "AES/GCM/NoPadding"
    private const val GCM_TAG_BITS = 128

    @Synchronized
    fun save(context: Context, apiKey: String) {
        val normalized = apiKey.trim()
        require(CeriCloudConfig.isValidApiKey(normalized)) {
            "API anahtarı geçersiz. 20-512 karakter olmalı ve yalnızca harf, rakam, kısa çizgi (-) veya alt çizgi (_) içermeli."
        }

        val cipher = Cipher.getInstance(TRANSFORMATION)
        cipher.init(Cipher.ENCRYPT_MODE, getOrCreateKey())
        val ciphertext = cipher.doFinal(normalized.toByteArray(Charsets.UTF_8))

        val saved = preferences(context).edit()
            .putString(PREF_IV, Base64.encodeToString(cipher.iv, Base64.NO_WRAP))
            .putString(PREF_CIPHERTEXT, Base64.encodeToString(ciphertext, Base64.NO_WRAP))
            .commit()

        check(saved) { "API anahtarı güvenli yerel depoya yazılamadı." }
    }

    @Synchronized
    fun get(context: Context): String? {
        return try {
            val prefs = preferences(context)
            val ivText = prefs.getString(PREF_IV, null) ?: return null
            val ciphertextText = prefs.getString(PREF_CIPHERTEXT, null) ?: return null
            val key = getExistingKey() ?: return null

            val iv = Base64.decode(ivText, Base64.NO_WRAP)
            val ciphertext = Base64.decode(ciphertextText, Base64.NO_WRAP)
            val cipher = Cipher.getInstance(TRANSFORMATION)
            cipher.init(Cipher.DECRYPT_MODE, key, GCMParameterSpec(GCM_TAG_BITS, iv))

            String(cipher.doFinal(ciphertext), Charsets.UTF_8)
                .takeIf { CeriCloudConfig.isValidApiKey(it) }
        } catch (_: Exception) {
            // Missing/invalidated Keystore key or corrupted ciphertext: ask the user to enter it again.
            null
        }
    }

    @Synchronized
    fun clear(context: Context) {
        val saved = preferences(context).edit().clear().commit()
        check(saved) { "Yerel kimlik bilgisi kaydı temizlenemedi." }

        val keyStore = KeyStore.getInstance(ANDROID_KEYSTORE)
        keyStore.load(null)
        if (keyStore.containsAlias(KEY_ALIAS)) {
            keyStore.deleteEntry(KEY_ALIAS)
        }
    }

    private fun preferences(context: Context) =
        context.applicationContext.getSharedPreferences(PREFS_NAME, Context.MODE_PRIVATE)

    private fun getExistingKey(): SecretKey? {
        val keyStore = KeyStore.getInstance(ANDROID_KEYSTORE)
        keyStore.load(null)
        return keyStore.getKey(KEY_ALIAS, null) as? SecretKey
    }

    private fun getOrCreateKey(): SecretKey {
        getExistingKey()?.let { return it }

        val generator = KeyGenerator.getInstance(
            KeyProperties.KEY_ALGORITHM_AES,
            ANDROID_KEYSTORE
        )
        generator.init(
            KeyGenParameterSpec.Builder(
                KEY_ALIAS,
                KeyProperties.PURPOSE_ENCRYPT or KeyProperties.PURPOSE_DECRYPT
            )
                .setKeySize(256)
                .setBlockModes(KeyProperties.BLOCK_MODE_GCM)
                .setEncryptionPaddings(KeyProperties.ENCRYPTION_PADDING_NONE)
                .setRandomizedEncryptionRequired(true)
                .build()
        )
        return generator.generateKey()
    }
}
