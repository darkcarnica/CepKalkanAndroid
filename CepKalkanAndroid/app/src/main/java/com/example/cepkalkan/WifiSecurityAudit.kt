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
        val risk = riskFor(encryption, validated, captive, details)
        if (!validated) details += "Android internet erişimini doğrulayamadı."
        if (captive) details += "Ağ giriş portalı kullanıyor olabilir; beklenmeyen oturum açma ekranlarına dikkat et."
        if (!privateDns) details += "Android Özel DNS etkin görünmüyor veya doğrulanamadı."
        return WifiSecurityReport(true, ssid, encryption, risk, validated, captive, privateDns, details)
    }

    internal fun encryptionName(securityType: Int): String = when (securityType) {
        0 -> "Açık ağ"
        1 -> "WEP"
        2 -> "PSK (kişisel ağ; WPA sürümü ayrıştırılamıyor)"
        3 -> "EAP (kurumsal ağ)"
        4 -> "SAE (WPA3-Personal)"
        5 -> "WPA3-Enterprise (192-bit)"
        6 -> "Enhanced Open (OWE)"
        7 -> "WAPI-PSK"
        8 -> "WAPI-Certificate"
        9 -> "WPA3-Enterprise"
        10 -> "OSEN"
        11 -> "Passpoint R1/R2"
        12 -> "Passpoint R3"
        13 -> "DPP (Wi-Fi Easy Connect)"
        else -> "Bilinmiyor"
    }

    internal fun riskFor(
        encryption: String,
        internetValidated: Boolean,
        captivePortal: Boolean,
        details: MutableList<String>
    ): WifiRisk {
        val risk = when {
            encryption == "Açık ağ" -> {
                details += "Bu ağ kablosuz şifreleme kullanmıyor; hassas işlemlerden kaçın."
                WifiRisk.HIGH
            }
            encryption == "WEP" -> {
                details += "WEP eski ve zayıftır; WPA2 veya WPA3 tercih et."
                WifiRisk.HIGH
            }
            encryption.startsWith("PSK (") -> {
                details += "Android PSK bilgisinden WPA sürümü ve şifre takımı kesin ayırt edilemiyor; yönlendiricide WPA2-AES veya WPA3 tercih et."
                WifiRisk.CAUTION
            }
            encryption == "Enhanced Open (OWE)" -> {
                details += "OWE kablosuz bağlantıyı şifreler ancak ağa erişimi kimlik doğrulamasıyla kısıtlamaz."
                WifiRisk.CAUTION
            }
            encryption == "EAP (kurumsal ağ)" -> {
                details += "Kurumsal EAP güvenliği sertifika ve kimlik doğrulama sunucusunun yapılandırmasına bağlıdır."
                if (internetValidated && !captivePortal) WifiRisk.GOOD else WifiRisk.CAUTION
            }
            encryption == "SAE (WPA3-Personal)" ||
                encryption == "WPA3-Enterprise (192-bit)" ||
                encryption == "WPA3-Enterprise" ||
                encryption == "Passpoint R1/R2" ||
                encryption == "Passpoint R3" -> {
                if (internetValidated && !captivePortal) WifiRisk.GOOD else WifiRisk.CAUTION
            }
            else -> {
                details += "Android güvenlik türünü gösterdi ancak Çeri bu ağ türünün güvenlik düzeyini sınıflandıramıyor."
                WifiRisk.UNKNOWN
            }
        }
        if (!internetValidated) details += "Android internet erişimini doğrulayamadı."
        if (captivePortal) details += "Ağ giriş portalı kullanıyor olabilir; beklenmeyen oturum açma ekranlarına dikkat et."
        return risk
    }

    private fun encryptionName(info: WifiInfo?): String {
        if (info == null || Build.VERSION.SDK_INT < 31) return "Bilinmiyor"
        return encryptionName(info.currentSecurityType)
    }
}
