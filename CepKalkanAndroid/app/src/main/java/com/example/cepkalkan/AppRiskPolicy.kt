package com.example.cepkalkan

/** Explainable triage rules shared by APK and installed-app inspection. */
internal enum class AppRiskLevel { CLEAR, REVIEW, HIGH }

internal data class AppRiskSignals(
    val requestedPermissions: Set<String>,
    val hasAccessibilityService: Boolean,
    val debuggable: Boolean = false,
    val testOnly: Boolean = false,
    val targetSdkVersion: Int = Int.MAX_VALUE,
    val exportedUnprotectedComponents: Int = 0
)

internal data class AppRiskAssessment(
    val score: Int,
    val level: AppRiskLevel,
    val signalCount: Int,
    val reasons: List<String>
)

internal object AppRiskPolicy {
    private val smsPermissions = setOf(
        "android.permission.SEND_SMS",
        "android.permission.RECEIVE_SMS",
        "android.permission.READ_SMS"
    )
    private val callLogPermissions = setOf(
        "android.permission.READ_CALL_LOG",
        "android.permission.WRITE_CALL_LOG"
    )
    private val contactPermissions = setOf(
        "android.permission.READ_CONTACTS",
        "android.permission.WRITE_CONTACTS"
    )

    fun assess(signals: AppRiskSignals): AppRiskAssessment {
        val permissions = signals.requestedPermissions
        var score = 0
        var signalCount = 0
        val reasons = mutableListOf<String>()

        fun add(points: Int, reason: String) {
            score += points
            signalCount++
            reasons += reason
        }

        if (permissions.any { it in smsPermissions }) add(3, "SMS okuma/alma/gönderme yeteneği")
        if (permissions.any { it in callLogPermissions }) add(2, "Arama kayıtlarına erişim")
        if ("android.permission.REQUEST_INSTALL_PACKAGES" in permissions) add(2, "Başka uygulama paketi yükleme isteği")
        if ("android.permission.SYSTEM_ALERT_WINDOW" in permissions) add(2, "Diğer uygulamaların üzerinde pencere açma")
        if (signals.hasAccessibilityService) add(3, "Erişilebilirlik hizmeti tanımlı")
        if (signals.debuggable) add(3, "Kurulu paket hata ayıklama modunda")
        if (signals.testOnly) add(2, "Paket test amaçlı olarak işaretlenmiş")
        if (signals.targetSdkVersion in 1..27) add(2, "Uygulama eski Android hedef API seviyesini kullanıyor")
        if (signals.exportedUnprotectedComponents >= 5) {
            add(1, "Beş veya daha fazla dışa açık, izin koruması olmayan bileşen (ek saldırı yüzeyi göstergesi)")
        }
        if (permissions.any { it in contactPermissions }) add(1, "Kişi verilerine erişim izni")
        if ("android.permission.RECORD_AUDIO" in permissions) add(1, "Mikrofon erişim izni")
        if ("android.permission.CAMERA" in permissions) add(1, "Kamera erişim izni")
        if (permissions.any {
                it == "android.permission.ACCESS_FINE_LOCATION" ||
                    it == "android.permission.ACCESS_COARSE_LOCATION"
            }) add(1, "Konum erişim izni")

        // HIGH requires multiple high-impact capabilities plus a separate
        // control/abuse context. SMS + call-log (even with privacy permissions
        // and many exported components) remains REVIEW without overlay or
        // accessibility evidence; legitimate communication apps can request
        // both capabilities.
        val hasSms = permissions.any { it in smsPermissions }
        val hasCallLog = permissions.any { it in callLogPermissions }
        val hasOverlay = "android.permission.SYSTEM_ALERT_WINDOW" in permissions
        val hasPackageInstall = "android.permission.REQUEST_INSTALL_PACKAGES" in permissions
        val combinedHighImpactPermissions =
            (hasSms && hasCallLog && hasOverlay) ||
                (hasSms && hasPackageInstall && hasOverlay) ||
                (hasCallLog && hasPackageInstall && hasOverlay)
        val highConfidenceCombination =
            (signals.hasAccessibilityService &&
                (hasSms || hasCallLog || hasOverlay || hasPackageInstall)) ||
                ((signals.debuggable || signals.testOnly) &&
                    (hasSms || hasCallLog || hasPackageInstall || hasOverlay ||
                        signals.hasAccessibilityService)) ||
                combinedHighImpactPermissions

        val level = when {
            score >= 6 && signalCount >= 2 && highConfidenceCombination -> AppRiskLevel.HIGH
            score >= 5 && signalCount >= 2 -> AppRiskLevel.REVIEW
            else -> AppRiskLevel.CLEAR
        }
        return AppRiskAssessment(score, level, signalCount, reasons)
    }
}
