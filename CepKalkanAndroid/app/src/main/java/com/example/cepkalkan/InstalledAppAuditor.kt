package com.example.cepkalkan

import android.content.Context
import android.content.pm.ApplicationInfo
import android.content.pm.ActivityInfo
import android.content.pm.ServiceInfo
import android.content.pm.PackageInfo
import android.content.pm.PackageManager
import android.os.Build
import android.os.SystemClock
import java.security.MessageDigest
import java.text.SimpleDateFormat
import java.util.Date
import java.util.Locale
import java.util.TimeZone

internal data class InstalledAppFinding(
    val label: String,
    val packageName: String,
    val versionName: String,
    val targetSdkVersion: Int,
    val installerPackage: String?,
    val signerSha256: String?,
    val isSystemApp: Boolean,
    val risk: AppRiskAssessment,
    val privacyPermissions: List<String>
)

internal data class InstalledAppAuditReport(
    val totalApps: Int,
    val highRiskCount: Int,
    val reviewCount: Int,
    val clearCount: Int,
    val errorCount: Int,
    val elapsedMillis: Long,
    val findings: List<InstalledAppFinding>,
    val preinstalledSystemApps: Int = 0,
    val storeInstalledAppsSkipped: Int = 0,
    val samsungUpdatedAppsSkipped: Int = 0,
    val cancelled: Boolean = false
) {
    fun toReport(): String = buildString {
        val generated = SimpleDateFormat("yyyy-MM-dd HH:mm:ss z", Locale("tr", "TR")).apply {
            timeZone = TimeZone.getDefault()
        }.format(Date())
        appendLine("ÇERİ · YÜKLÜ UYGULAMA GÜVENLİK DENETİMİ")
        appendLine("Rapor zamanı: ${generated}")
        appendLine("İncelenen uygulama: ${totalApps}")
        appendLine("Taranmadan atlanan sistem uygulaması: ${preinstalledSystemApps}")
        appendLine("Google Play / Samsung Galaxy Store uygulaması olarak atlanan: ${storeInstalledAppsSkipped}")
        appendLine("Samsung Update Center + doğrulanmış Samsung imzası ile atlanan: ${samsungUpdatedAppsSkipped}")
        if (cancelled) appendLine("Uygulama denetimi kullanıcı isteğiyle durduruldu; rapor kısmidir.")
        appendLine("Kullanıcı uygulamalarında yüksek risk sinyali: ${highRiskCount}")
        appendLine("Kullanıcı uygulamalarında inceleme önerisi: ${reviewCount}")
        appendLine("Kullanıcı uygulamalarında belirgin risk kombinasyonu bulunmayan: ${clearCount}")
        appendLine("Okuma hatası: ${errorCount}")
        appendLine("Süre: ${elapsedMillis} ms")
        appendLine()
        appendLine("ÖNEMLİ: Bu rapor izin ve paket yapılandırması sinyallerini değerlendirir. Tek başına virüs tespiti veya güvenlik garantisi değildir.")
        appendLine("Yüksek risk sınıfı yalnızca güçlü yetki ve davranış sinyallerinin belirli birleşimlerinde verilir; kamera, mikrofon, konum, kişiler ve dışa açık bileşen sayısı tek başına kötü amaçlılık kanıtı değildir.")
        appendLine("İmza SHA-256 parmak izi yayıncı kimliğini karşılaştırmaya yarar; tek başına güvenilirlik kanıtı değildir.")
        appendLine("Google Play ve Samsung Galaxy Store üzerinden kurulan uygulamalar kapsam dışıdır. Diğer yükleme kaynakları güvenli oldukları anlamına gelmez.")
        appendLine("Android tarafından fabrika çıkışında yüklenmiş veya sistem güncellemesiyle yenilenmiş uygulamalar, olağan sistem izinleri nedeniyle şüpheli sayılmaz. Bu ayrım zararlı yazılım garantisi değildir; bilinen hash/YARA bulguları ayrı tarama akışında değerlendirilir.")
        appendLine()

        val riskFindings = findings.filter { it.risk.level != AppRiskLevel.CLEAR }
        val privacyOnlyFindings = findings.filter { it.risk.level == AppRiskLevel.CLEAR }

        if (riskFindings.isEmpty() && privacyOnlyFindings.isEmpty()) {
            if (!cancelled) {
                appendLine("İnceleme gerektiren hassas izin beyanı veya yüksek riskli birleşim bulunmadı.")
            }
        } else {
            if (riskFindings.isNotEmpty()) {
                appendLine("RİSK / İNCELEME ÖNERİSİ")
                riskFindings.forEachIndexed { index, app ->
                    val level = when (app.risk.level) {
                        AppRiskLevel.HIGH -> "YÜKSEK RİSK SİNYALİ"
                        AppRiskLevel.REVIEW -> "İNCELENMELİ"
                        AppRiskLevel.CLEAR -> "HASSAS İZİN"
                    }
                    appendLine()
                    appendLine("${index + 1}. $level · ${app.label}")
                    appendLine("Paket: ${app.packageName}")
                    appendLine("Sürüm: ${app.versionName} · Hedef API: ${app.targetSdkVersion}")
                    appendLine("Sistem uygulaması: ${if (app.isSystemApp) "Evet" else "Hayır"}")
                    appendLine("Yükleme kaynağı: ${app.installerPackage ?: "Android tarafından bildirilmedi"}")
                    appendLine("İmza sertifikası SHA-256: ${app.signerSha256 ?: "okunamadı"}")
                    if (app.risk.reasons.isNotEmpty()) {
                        appendLine("Risk sinyalleri:")
                        app.risk.reasons.forEach { appendLine(" - $it") }
                    }
                    if (app.privacyPermissions.isNotEmpty()) {
                        appendLine("Hassas izin beyanları:")
                        app.privacyPermissions.forEach { appendLine(" - $it") }
                    }
                }
            }
            if (privacyOnlyFindings.isNotEmpty()) {
                appendLine()
                appendLine("HASSAS İZİN BİLDİRİMLERİ (tek başına risk veya virüs kanıtı değildir)")
                privacyOnlyFindings.forEachIndexed { index, app ->
                    appendLine()
                    appendLine("${index + 1}. HASSAS İZİN · ${app.label}")
                    appendLine("Paket: ${app.packageName}")
                    appendLine("Sürüm: ${app.versionName} · Hedef API: ${app.targetSdkVersion}")
                    appendLine("Sistem uygulaması: ${if (app.isSystemApp) "Evet" else "Hayır"}")
                    appendLine("Yükleme kaynağı: ${app.installerPackage ?: "Android tarafından bildirilmedi"}")
                    appendLine("İmza sertifikası SHA-256: ${app.signerSha256 ?: "okunamadı"}")
                    if (app.privacyPermissions.isNotEmpty()) {
                        appendLine("Hassas izin beyanları:")
                        app.privacyPermissions.forEach { appendLine(" - $it") }
                    }
                }
            }
        }
        appendLine()
        appendLine("KAPSAM: Android PackageManager tarafından görünür kılınan uygulamalar. Android'in korumalı sistem alanları ve uygulamaların özel verileri bu denetimin kapsamı dışındadır.")
    }
}

internal object InstalledAppAuditor {
    private val privacyPermissionLabels = linkedMapOf(
        "android.permission.READ_SMS" to "SMS okuma",
        "android.permission.RECEIVE_SMS" to "SMS alma",
        "android.permission.SEND_SMS" to "SMS gönderme",
        "android.permission.READ_CALL_LOG" to "Arama kayıtlarını okuma",
        "android.permission.WRITE_CALL_LOG" to "Arama kayıtlarını değiştirme",
        "android.permission.READ_CONTACTS" to "Kişileri okuma",
        "android.permission.WRITE_CONTACTS" to "Kişileri değiştirme",
        "android.permission.RECORD_AUDIO" to "Mikrofon",
        "android.permission.CAMERA" to "Kamera",
        "android.permission.ACCESS_FINE_LOCATION" to "Kesin konum",
        "android.permission.ACCESS_COARSE_LOCATION" to "Yaklaşık konum",
        "android.permission.REQUEST_INSTALL_PACKAGES" to "Uygulama yükleme isteği",
        "android.permission.SYSTEM_ALERT_WINDOW" to "Diğer uygulamaların üzerinde pencere"
    )

    fun audit(context: Context, isCancelled: () -> Boolean = { false }): InstalledAppAuditReport {
        val started = SystemClock.elapsedRealtime()
        val packageManager = context.packageManager
        val packages = installedPackages(packageManager)
        var errors = 0
        var inspectedCount = 0
        var clearCount = 0
        var highCount = 0
        var reviewCount = 0
        var preinstalledSystemApps = 0
        var storeInstalledAppsSkipped = 0
        var samsungUpdatedAppsSkipped = 0
        var cancelled = false
        val findings = mutableListOf<InstalledAppFinding>()
        val samsungUpdateCenterSignerCache = mutableMapOf<String, String>()

        packages.forEach { info ->
            if (isCancelled()) {
                cancelled = true
                return@forEach
            }
            val packageName = info.packageName ?: return@forEach
            if (packageName == context.packageName) return@forEach
            try {
                val appInfo = info.applicationInfo ?: run {
                    errors++
                    return@forEach
                }
                val flags = appInfo.flags
                if (AppPackageOriginPolicy.isPreinstalledSystemApp(flags)) {
                    preinstalledSystemApps++
                    return@forEach
                }
                val installer = AppPackageOriginPolicy.installSource(packageManager, packageName)
                if (AppPackageOriginPolicy.isTrustedStoreInstaller(installer)) {
                    storeInstalledAppsSkipped++
                    return@forEach
                }

                val targetSignerSha256 = if (
                    installer == AppPackageOriginPolicy.SAMSUNG_UPDATE_CENTER_PACKAGE
                ) signerFingerprints(info) else null
                val installerSignerSha256 = if (
                    installer == AppPackageOriginPolicy.SAMSUNG_UPDATE_CENTER_PACKAGE
                ) {
                    samsungUpdateCenterSignerCache.getOrPut(installer) {
                        signerFingerprints(packageManager, installer).orEmpty()
                    }
                } else null
                if (AppPackageOriginPolicy.isTrustedSamsungUpdate(
                        targetPackageName = packageName,
                        installerPackageName = installer,
                        targetSignerSha256 = targetSignerSha256,
                        installerSignerSha256 = installerSignerSha256
                    )
                ) {
                    samsungUpdatedAppsSkipped++
                    return@forEach
                }

                inspectedCount++

                val requested = info.requestedPermissions?.toSet().orEmpty()
                val hasAccessibility = info.services.orEmpty().any {
                    it.permission == "android.permission.BIND_ACCESSIBILITY_SERVICE"
                }
                val exportedUnprotected = countExportedUnprotected(info)
                val risk = AppRiskPolicy.assess(
                    AppRiskSignals(
                        requestedPermissions = requested,
                        hasAccessibilityService = hasAccessibility,
                        debuggable = flags and ApplicationInfo.FLAG_DEBUGGABLE != 0,
                        testOnly = flags and ApplicationInfo.FLAG_TEST_ONLY != 0,
                        targetSdkVersion = appInfo.targetSdkVersion,
                        exportedUnprotectedComponents = exportedUnprotected
                    )
                )

                when (risk.level) {
                    AppRiskLevel.HIGH -> highCount++
                    AppRiskLevel.REVIEW -> reviewCount++
                    AppRiskLevel.CLEAR -> clearCount++
                }

                val privacy = privacyPermissionLabels.filterKeys { it in requested }.values.toList()
                if (risk.level != AppRiskLevel.CLEAR || privacy.isNotEmpty()) {
                    findings += InstalledAppFinding(
                        label = runCatching { appInfo.loadLabel(packageManager).toString() }
                            .getOrNull()?.take(100)?.ifBlank { packageName } ?: packageName,
                        packageName = packageName,
                        versionName = info.versionName ?: "Bilinmiyor",
                        targetSdkVersion = appInfo.targetSdkVersion,
                        installerPackage = installer,
                        signerSha256 = targetSignerSha256 ?: signerFingerprints(info),
                        isSystemApp = false,
                        risk = risk,
                        privacyPermissions = privacy
                    )
                }
            } catch (_: Exception) {
                errors++
            }
        }

        cancelled = cancelled || isCancelled()
        val ordered = findings.sortedWith(
            compareByDescending<InstalledAppFinding> {
                when (it.risk.level) {
                    AppRiskLevel.HIGH -> 2
                    AppRiskLevel.REVIEW -> 1
                    AppRiskLevel.CLEAR -> 0
                }
            }.thenByDescending { it.risk.score }
                .thenBy { it.label.lowercase(Locale.ROOT) }
        )

        return InstalledAppAuditReport(
            totalApps = inspectedCount,
            highRiskCount = highCount,
            reviewCount = reviewCount,
            clearCount = clearCount,
            errorCount = errors,
            elapsedMillis = (SystemClock.elapsedRealtime() - started).coerceAtLeast(0L),
            findings = ordered.take(MAX_REPORTED_APPS),
            preinstalledSystemApps = preinstalledSystemApps,
            storeInstalledAppsSkipped = storeInstalledAppsSkipped,
            samsungUpdatedAppsSkipped = samsungUpdatedAppsSkipped,
            cancelled = cancelled
        )
    }

    @Suppress("DEPRECATION")
    private fun installedPackages(packageManager: PackageManager): List<PackageInfo> {
        val signingFlag = if (Build.VERSION.SDK_INT >= 28) {
            PackageManager.GET_SIGNING_CERTIFICATES
        } else {
            PackageManager.GET_SIGNATURES
        }
        val flags = PackageManager.GET_PERMISSIONS or
            PackageManager.GET_SERVICES or
            PackageManager.GET_ACTIVITIES or
            PackageManager.GET_RECEIVERS or
            PackageManager.GET_PROVIDERS or signingFlag

        return if (Build.VERSION.SDK_INT >= 33) {
            packageManager.getInstalledPackages(PackageManager.PackageInfoFlags.of(flags.toLong()))
        } else {
            packageManager.getInstalledPackages(flags)
        }
    }

    private fun countExportedUnprotected(info: PackageInfo): Int {
        var count = 0
        info.activities.orEmpty().forEach { if (isExportedWithoutPermission(it)) count++ }
        info.services.orEmpty().forEach { if (isExportedWithoutPermission(it)) count++ }
        info.receivers.orEmpty().forEach { if (isExportedWithoutPermission(it)) count++ }
        info.providers.orEmpty().forEach { provider ->
            if (provider.exported && provider.readPermission.isNullOrBlank() &&
                provider.writePermission.isNullOrBlank()
            ) count++
        }
        return count
    }

    private fun isExportedWithoutPermission(component: ActivityInfo): Boolean =
        component.exported && component.permission.isNullOrBlank()

    private fun isExportedWithoutPermission(component: ServiceInfo): Boolean =
        component.exported && component.permission.isNullOrBlank()

    @Suppress("DEPRECATION")
    private fun signerFingerprints(packageManager: PackageManager, packageName: String): String? =
        runCatching {
            val flags = if (Build.VERSION.SDK_INT >= 28) {
                PackageManager.GET_SIGNING_CERTIFICATES
            } else {
                PackageManager.GET_SIGNATURES
            }
            val info = if (Build.VERSION.SDK_INT >= 33) {
                packageManager.getPackageInfo(
                    packageName,
                    PackageManager.PackageInfoFlags.of(flags.toLong())
                )
            } else {
                packageManager.getPackageInfo(packageName, flags)
            }
            signerFingerprints(info)
        }.getOrNull()

    @Suppress("DEPRECATION")
    private fun signerFingerprints(info: PackageInfo): String? {
        val signers = if (Build.VERSION.SDK_INT >= 28) {
            info.signingInfo?.apkContentsSigners?.toList()
        } else {
            info.signatures?.toList()
        }
        val fingerprints = signers.orEmpty().mapNotNull { signature ->
            runCatching {
                MessageDigest.getInstance("SHA-256")
                    .digest(signature.toByteArray())
                    .joinToString("") { byte -> "%02X".format(byte) }
            }.getOrNull()
        }.distinct().sorted()
        return fingerprints.takeIf { it.isNotEmpty() }?.joinToString(", ")
    }

    private const val MAX_REPORTED_APPS = 30
}
