package com.example.cepkalkan

import android.content.Context
import android.net.ConnectivityManager
import android.net.NetworkCapabilities
import android.net.wifi.WifiInfo
import android.net.wifi.WifiManager
import android.os.Build

internal enum class WifiRisk { GOOD, CAUTION, HIGH, UNKNOWN }

internal data class WifiSecurityReport(
    val connected: Boolean,
    val ssid: String?,
    val encryption: String,
    val risk: WifiRisk,
    val internetValidated: Boolean,
    val captivePortal: Boolean,
    val privateDnsActive: Boolean,
    val details: List<String>
) {
    fun toReport(): String = buildString {
        appendLine("ÇERİ · WI-FI GÜVENLİK KONTROLÜ")
        if (!connected) {
            appendLine("Wi-Fi bağlantısı bulunmuyor.")
            return@buildString
        }
        appendLine("Ağ: " + (ssid ?: "Android tarafından gizlendi"))
        appendLine("Şifreleme: " + encryption)
        val riskName = when (risk) {
            WifiRisk.GOOD -> "Düşük"
            WifiRisk.CAUTION -> "Dikkat"
            WifiRisk.HIGH -> "Yüksek"
            WifiRisk.UNKNOWN -> "Belirlenemedi"
        }
        appendLine("Risk: " + riskName)
        appendLine("İnternet doğrulaması: " + if (internetValidated) "Başarılı" else "Doğrulanmadı")
        appendLine("Giriş portalı: " + if (captivePortal) "Algılandı" else "Algılanmadı")
        appendLine("Özel DNS: " + if (privateDnsActive) "Etkin" else "Etkin değil / doğrulanamadı")
        details.forEach { appendLine(" - " + it) }
        appendLine()
        appendLine("Not: Bu kontrol görülebilen Wi-Fi özelliklerini inceler; yönlendiriciyi, sahte erişim noktalarını veya ağdaki diğer cihazları taramaz.")
    }
}

internal object WifiSecurityAudit {
    fun inspect(context: Context): WifiSecurityReport {
        val manager = context.getSystemService(Context.CONNECTIVITY_SERVICE) as ConnectivityManager
        val network = manager.activeNetwork
        val capabilities = network?.let(manager::getNetworkCapabilities)
        if (capabilities?.hasTransport(NetworkCapabilities.TRANSPORT_WIFI) != true) {
            return WifiSecurityReport(false, null, "Wi-Fi bağlı değil", WifiRisk.UNKNOWN, false, false, false, emptyList())
        }
        val info = try {
            if (Build.VERSION.SDK_INT >= 29) capabilities.transportInfo as? WifiInfo
            else {
                @Suppress("DEPRECATION")
                (context.applicationContext.getSystemService(Context.WIFI_SERVICE) as WifiManager).connectionInfo
            }
        } catch (_: Exception) { null }

        val ssid = info?.ssid?.takeIf { it.isNotBlank() && it != WifiManager.UNKNOWN_SSID }?.removeSurrounding("\"")
        val encryption = encryptionName(info)
        val validated = capabilities.hasCapability(NetworkCapabilities.NET_CAPABILITY_VALIDATED)
        val captive = capabilities.hasCapability(NetworkCapabilities.NET_CAPABILITY_CAPTIVE_PORTAL)
        val privateDns = if (Build.VERSION.SDK_INT >= 28) network?.let(manager::getLinkProperties)?.isPrivateDnsActive == true else false
        val details = mutableListOf<String>()
        val risk = when (encryption) {
            "Açık ağ" -> {
                details += "Bu ağ kablosuz şifreleme kullanmıyor; hassas işlemlerden kaçın."
                WifiRisk.HIGH
            }
            "WEP" -> {
                details += "WEP eski ve zayıftır; WPA2 veya WPA3 tercih et."
                WifiRisk.HIGH
            }
            "WPA2-Personal", "WPA3-Personal", "WPA2/WPA3 Enterprise", "Enhanced Open (OWE)" ->
                if (validated && !captive) WifiRisk.GOOD else WifiRisk.CAUTION
            else -> {
                details += "Android ağ şifreleme türünü açıklamadı."
                WifiRisk.UNKNOWN
            }
        }
        if (!validated) details += "Android internet erişimini doğrulayamadı."
        if (captive) details += "Ağ giriş portalı kullanıyor olabilir; beklenmeyen oturum açma ekranlarına dikkat et."
        if (!privateDns) details += "Android Özel DNS etkin görünmüyor veya doğrulanamadı."
        return WifiSecurityReport(true, ssid, encryption, risk, validated, captive, privateDns, details)
    }

    private fun encryptionName(info: WifiInfo?): String {
        if (info == null || Build.VERSION.SDK_INT < 31) return "Bilinmiyor"
        return when (info.currentSecurityType) {
            0 -> "Açık ağ"
            1 -> "WEP"
            2 -> "WPA2-Personal"
            3, 5, 9 -> "WPA2/WPA3 Enterprise"
            4 -> "WPA3-Personal"
            6 -> "Enhanced Open (OWE)"
            7 -> "WAPI-PSK"
            8 -> "WAPI-Certificate"
            else -> "Bilinmiyor"
        }
    }
}
