package com.example.cepkalkan

import android.content.Context
import android.security.keystore.KeyGenParameterSpec
import android.security.keystore.KeyProperties
import android.util.Base64
import org.json.JSONObject
import java.net.IDN
import java.net.URI
import java.net.URLEncoder
import java.net.URL
import java.nio.charset.StandardCharsets
import java.security.KeyStore
import javax.crypto.Cipher
import javax.crypto.KeyGenerator
import javax.crypto.SecretKey
import javax.crypto.spec.GCMParameterSpec
import javax.net.ssl.HttpsURLConnection

internal data class UrlCheckResult(
    val url: String,
    val threatTypes: List<String>,
    val localWarnings: List<String>,
    val error: String? = null,
    val localDomainBlocked: Boolean = false
) {
    val isThreat: Boolean get() = threatTypes.isNotEmpty() || localDomainBlocked

    fun report(): String = buildString {
        appendLine("ÇERİ · BAĞLANTI GÜVENLİK KONTROLÜ")
        appendLine("Adres: $url")
        if (localDomainBlocked) {
            appendLine("SONUÇ: Adres Çeri'nin yerel engel listesinde bulunuyor.")
        }
        when {
            error != null -> appendLine("Çevrimiçi kontrol yapılamadı: $error")
            threatTypes.isNotEmpty() -> {
                appendLine("Google Web Risk eşleşmesi bulundu.")
                appendLine("Tehdit türleri: ${threatTypes.joinToString(", ")}")
            }
            else -> appendLine("Çevrimiçi sorgulanan listelerde eşleşme bulunmadı. Bu, adresin kesin güvenli olduğu anlamına gelmez.")
        }
        if (localWarnings.isNotEmpty()) {
            appendLine()
            appendLine("Yerel şüpheli adres sinyalleri:")
            localWarnings.forEach { appendLine(" - $it") }
        }
        appendLine()
        appendLine("Gizlilik: Tam URL yalnızca açık onay verilirse Google Web Risk servisine gönderilir. Çeri URL geçmişi tutmaz.")
    }
}

internal object WebRiskKeyVault {
    private const val PREFS = "ceri_security_settings"
    private const val KEY_NAME = "webrisk_api_key"
    private const val KEY_ALIAS = "ceri_webrisk_key"

    fun save(context: Context, rawKey: String) {
        val key = rawKey.trim()
        require(key.length in 20..256 && key.none(Char::isWhitespace)) { "API anahtarı biçimi geçersiz." }
        val cipher = Cipher.getInstance("AES/GCM/NoPadding")
        cipher.init(Cipher.ENCRYPT_MODE, secretKey())
        val encrypted = cipher.doFinal(key.toByteArray(StandardCharsets.UTF_8))
        val value = Base64.encodeToString(cipher.iv + encrypted, Base64.NO_WRAP)
        context.getSharedPreferences(PREFS, Context.MODE_PRIVATE).edit().putString(KEY_NAME, value).apply()
    }

    fun read(context: Context): String? {
        val encoded = context.getSharedPreferences(PREFS, Context.MODE_PRIVATE).getString(KEY_NAME, null) ?: return null
        return try {
            val packed = Base64.decode(encoded, Base64.NO_WRAP)
            require(packed.size > 28)
            val iv = packed.copyOfRange(0, 12)
            val ciphertext = packed.copyOfRange(12, packed.size)
            val cipher = Cipher.getInstance("AES/GCM/NoPadding")
            cipher.init(Cipher.DECRYPT_MODE, secretKey(), GCMParameterSpec(128, iv))
            String(cipher.doFinal(ciphertext), StandardCharsets.UTF_8)
        } catch (_: Exception) {
            null
        }
    }

    fun clear(context: Context) {
        context.getSharedPreferences(PREFS, Context.MODE_PRIVATE).edit().remove(KEY_NAME).apply()
    }

    private fun secretKey(): SecretKey {
        val store = KeyStore.getInstance("AndroidKeyStore").apply { load(null) }
        (store.getKey(KEY_ALIAS, null) as? SecretKey)?.let { return it }
        val generator = KeyGenerator.getInstance(KeyProperties.KEY_ALGORITHM_AES, "AndroidKeyStore")
        generator.init(
            KeyGenParameterSpec.Builder(KEY_ALIAS, KeyProperties.PURPOSE_ENCRYPT or KeyProperties.PURPOSE_DECRYPT)
                .setBlockModes(KeyProperties.BLOCK_MODE_GCM)
                .setEncryptionPaddings(KeyProperties.ENCRYPTION_PADDING_NONE)
                .setRandomizedEncryptionRequired(true)
                .setKeySize(256)
                .build()
        )
        return generator.generateKey()
    }
}

internal object UrlSafety {
    private val shorteners = setOf("bit.ly", "tinyurl.com", "t.co", "goo.gl", "ow.ly", "is.gd", "cutt.ly", "lnkd.in")
    private val riskyWords = listOf("login", "verify", "account", "payment", "secure", "password", "odeme", "dogrula", "banka", "kargo")

    fun canonicalize(raw: String): String {
        val value = raw.trim().removeSurrounding("<", ">")
        require(value.isNotEmpty() && value.length <= 4096) { "URL boş veya çok uzun." }
        val withScheme = if (value.startsWith("http://", true) || value.startsWith("https://", true)) value else "https://$value"
        val parsed = URI(withScheme)
        val scheme = parsed.scheme?.lowercase() ?: error("URL şeması geçersiz.")
        require(scheme == "http" || scheme == "https") { "Yalnızca HTTP ve HTTPS adresleri denetlenir." }
        require(parsed.rawUserInfo == null) { "Kullanıcı bilgisi içeren URL reddedildi." }
        val hostRaw = parsed.host ?: error("URL alan adı okunamadı.")
        val host = IDN.toASCII(hostRaw, IDN.USE_STD3_ASCII_RULES).lowercase()
        require(host.length <= 253 && host.contains('.')) { "Alan adı geçersiz." }
        val path = parsed.rawPath?.ifBlank { "/" } ?: "/"
        val port = if (parsed.port >= 0) ":${parsed.port}" else ""
        val query = parsed.rawQuery?.let { "?$it" } ?: ""
        return "$scheme://$host$port$path$query"
    }

    fun warnings(url: String): List<String> {
        val parsed = URI(canonicalize(url))
        val host = parsed.host.lowercase()
        val pathAndQuery = (parsed.rawPath.orEmpty() + "?" + parsed.rawQuery.orEmpty()).lowercase()
        val findings = mutableListOf<String>()
        if (host.startsWith("xn--") || host.split('.').any { it.startsWith("xn--") }) findings += "Punycode alan adı (benzer karakterli alan adı olasılığı)"
        if (host.matches(Regex("""\d{1,3}(\.\d{1,3}){3}"""))) findings += "Alan adı yerine doğrudan IPv4 adresi"
        if (host.split('.').size >= 5) findings += "Çok sayıda alt alan adı"
        if (host.length > 50) findings += "Alışılmadık derecede uzun alan adı"
        if (shorteners.any { host == it || host.endsWith(".$it") }) findings += "URL kısaltma servisi"
        if (parsed.scheme == "http") findings += "Şifrelenmemiş HTTP"
        if (riskyWords.count { pathAndQuery.contains(it) } >= 2) findings += "Giriş, ödeme veya doğrulama ifadeleri URL içinde"
        return findings.distinct()
    }
}

internal object WebRiskLookup {
    private const val CONNECT_TIMEOUT_MS = 7000
    private const val READ_TIMEOUT_MS = 7000

    fun check(context: Context, rawUrl: String): UrlCheckResult {
        val canonical = UrlSafety.canonicalize(rawUrl)
        val local = UrlSafety.warnings(canonical)
        val host = URI(canonical).host ?: error("URL alan adı okunamadı.")
        val locallyBlocked = DomainBlocklist.isBlocked(context, host)
        val key = WebRiskKeyVault.read(context)
            ?: return UrlCheckResult(
                canonical, emptyList(), local,
                "Google Web Risk API anahtarı ayarlanmamış.",
                localDomainBlocked = locallyBlocked
            )
        val queryUrl = URLEncoder.encode(canonical, StandardCharsets.UTF_8.name())
        val queryKey = URLEncoder.encode(key, StandardCharsets.UTF_8.name())
        val endpoint = "https://webrisk.googleapis.com/v1/uris:search" +
            "?threatTypes=SOCIAL_ENGINEERING&threatTypes=MALWARE&threatTypes=UNWANTED_SOFTWARE" +
            "&uri=$queryUrl&key=$queryKey"
        val connection = URL(endpoint).openConnection() as HttpsURLConnection
        connection.connectTimeout = CONNECT_TIMEOUT_MS
        connection.readTimeout = READ_TIMEOUT_MS
        connection.requestMethod = "GET"
        connection.instanceFollowRedirects = false
        connection.setRequestProperty("Accept", "application/json")
        return try {
            val status = connection.responseCode
            if (status !in 200..299) {
                val detail = connection.errorStream?.bufferedReader()?.use { it.readText() }.orEmpty().take(300)
                UrlCheckResult(canonical, emptyList(), local, "Web Risk HTTP $status: $detail", localDomainBlocked = locallyBlocked)
            } else {
                val body = connection.inputStream.bufferedReader(StandardCharsets.UTF_8).use { it.readText() }
                val threat = JSONObject(body).optJSONObject("threat")
                val values = threat?.optJSONArray("threatTypes")
                val types = buildList {
                    if (values != null) for (i in 0 until values.length()) add(values.optString(i))
                }
                UrlCheckResult(canonical, types, local, localDomainBlocked = locallyBlocked)
            }
        } catch (e: Exception) {
            UrlCheckResult(canonical, emptyList(), local, e.message ?: e.javaClass.simpleName, localDomainBlocked = locallyBlocked)
        } finally {
            connection.disconnect()
        }
    }
}
