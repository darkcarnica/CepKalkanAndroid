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

internal object NotificationAccessStatus {
    fun enabled(context: Context): Boolean {
        val setting = Settings.Secure.getString(context.contentResolver, "enabled_notification_listeners").orEmpty()
        val target = ComponentName(context, MessageFraudNotificationService::class.java).flattenToString()
        return setting.split(':').any { it.equals(target, ignoreCase = true) }
    }
}

/** Message notification previews are analyzed locally; contents are not persisted or uploaded. */
class MessageFraudNotificationService : NotificationListenerService() {
    override fun onNotificationPosted(sbn: StatusBarNotification) {
        if (sbn.packageName == packageName) return
        val notification = sbn.notification ?: return
        val extras = notification.extras ?: return
        val pieces = mutableListOf<String>()
        extras.getCharSequence(Notification.EXTRA_TITLE)?.toString()?.let(pieces::add)
        extras.getCharSequence(Notification.EXTRA_TEXT)?.toString()?.let(pieces::add)
        extras.getCharSequence(Notification.EXTRA_BIG_TEXT)?.toString()?.let(pieces::add)
        extras.getCharSequenceArray(Notification.EXTRA_TEXT_LINES)?.forEach { pieces += it.toString() }
        val text = pieces.joinToString(" ").take(6000)
        if (text.isBlank()) return
        val isMessage = notification.category == Notification.CATEGORY_MESSAGE ||
            notification.category == "msg" ||
            Regex("""(?i)\b(?:https?://|www\.)[^\s<>()]+""").containsMatchIn(text)
        if (!isMessage) return
        val assessment = SmsFraudAnalyzer.assess(text)
        if (assessment.suspicious) notifyUser(sbn.packageName, assessment)
    }

    private fun notifyUser(source: String, assessment: MessageFraudAssessment) {
        val manager = getSystemService(Context.NOTIFICATION_SERVICE) as NotificationManager
        val channel = "ceri_message_fraud"
        if (Build.VERSION.SDK_INT >= 26) {
            manager.createNotificationChannel(NotificationChannel(channel, "Çeri mesaj dolandırıcılık uyarıları", NotificationManager.IMPORTANCE_HIGH))
        }
        val builder = if (Build.VERSION.SDK_INT >= 26) Notification.Builder(this, channel) else {
            @Suppress("DEPRECATION")
            Notification.Builder(this)
        }
        val notice = builder.setSmallIcon(android.R.drawable.stat_sys_warning)
            .setContentTitle("Çeri: Şüpheli mesaj işareti")
            .setContentText(assessment.reasons.take(2).joinToString(" · "))
            .setStyle(Notification.BigTextStyle().bigText(assessment.reasons.joinToString("\n")))
            .setAutoCancel(true)
            .build()
        manager.notify(source.hashCode() xor System.currentTimeMillis().toInt(), notice)
    }
}
