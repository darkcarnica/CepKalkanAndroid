package com.example.cepkalkan

import android.app.Notification
import android.app.NotificationChannel
import android.app.NotificationManager
import android.content.ComponentName
import android.content.Context
import android.os.Build
import android.provider.Settings
import android.service.notification.NotificationListenerService
import android.service.notification.StatusBarNotification

internal data class MessageFraudAssessment(val score: Int, val reasons: List<String>) {
    val suspicious: Boolean get() = score >= 3
}

internal object SmsFraudAnalyzer {
    private val urgencyWords = listOf("acil", "hemen", "son uyarı", "24 saat", "hesabınız kapatılacak", "hesabınız askıya", "son şans", "urgent", "immediately", "suspended")
    private val sensitiveWords = listOf("şifre", "parola", "sms kod", "doğrulama kod", "tek kullanımlık", "otp", "kart bilg", "cvc", "cvv", "pin kod", "password", "one-time code")
    private val paymentWords = listOf("ödeme yap", "ödemeniz", "kargo ücreti", "gümrük ücreti", "vergi borcu", "ceza ödeme", "iade al", "hesabınızı doğrula", "payment required", "delivery fee")

    fun assess(message: String): MessageFraudAssessment {
        val text = message.lowercase()
        val reasons = mutableListOf<String>()
        val hasUrl = Regex("""(?i)\b(?:https?://|www\.)[^\s<>()]+""").containsMatchIn(text)
        if (urgencyWords.any(text::contains)) reasons += "Acil işlem veya hesap kapatma baskısı"
        if (sensitiveWords.any(text::contains)) reasons += "Şifre / doğrulama kodu / kart bilgisi isteme"
        if (paymentWords.any(text::contains)) reasons += "Beklenmeyen ödeme, kargo veya borç talebi"
        if (hasUrl) reasons += "Mesajda bağlantı bulunması"
        val score = when {
            hasUrl && reasons.size >= 3 -> 5
            hasUrl && reasons.size >= 2 -> 4
            reasons.size >= 3 -> 3
            else -> reasons.size
        }
        return MessageFraudAssessment(score, reasons.distinct())
    }
}
