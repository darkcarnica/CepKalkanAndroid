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
    val cancelled: Boolean = false,
    val visibleAppsCount: Int = totalApps,
    val ownPackageSkipped: Int = 0,
    val unclassifiedPackages: Int = 0,
    val inventoryComplete: Boolean = true
) {
    val isPartial: Boolean
        get() = cancelled || !inventoryComplete || errorCount > 0 || unclassifiedPackages > 0

    fun toReport(): String = buildString {
        appendLine("ÇERİ · YÜKLÜ UYGULAMA DENETİMİ")
        appendLine(
            when {
                cancelled -> "Uygulama denetimi tamamlanmadı."
                isPartial -> "Uygulama denetimi tamamlandı; kapsamın bir bölümü doğrulanamadı."
                else -> "Görünür yüklü uygulama envanteri denetlendi."
            }
        )
        appendLine("Android tarafından listelenen uygulama paketi: $visibleAppsCount")
        appendLine("Çeri uygulaması olarak atlanan: $ownPackageSkipped")
        appendLine("İzin denetiminden atlanan önceden yüklenmiş sistem uygulaması: $preinstalledSystemApps")
        appendLine("İzin denetiminden atlanan güvenilir mağaza kaynaklı uygulama: $storeInstalledAppsSkipped")
        appendLine("İzin denetiminden atlanan doğrulanmış Samsung güncellemesi: $samsungUpdatedAppsSkipped")
        appendLine("Denetim için uygun kullanıcı uygulaması: $totalApps")
        appendLine("Denetlenen uygulama: ${highRiskCount + reviewCount + clearCount}")
        if (unclassifiedPackages > 0) appendLine("Paket adı çözümlenemediği için sınıflandırılamayan: $unclassifiedPackages")
        if (errorCount > 0) appendLine("Denetim hatası: $errorCount")
        if (!inventoryComplete || unclassifiedPackages > 0 || errorCount > 0) appendLine("KAPSAM UYARISI: Uygulama envanteri alınamadı, eksik, bazı paketler sınıflandırılamadı veya paket denetiminde hata oluştu; bu denetim temiz kabul edilmemelidir.")
        if (cancelled) appendLine("Denetim kısmidir; sonuç temiz olarak değerlendirilmemelidir.")
        appendLine("İzin ve paket yapılandırması sinyalleri tek başına zararlı yazılım kanıtı değildir. Temiz uygulamalar ve olağan hassas izinler ana raporda listelenmez.")
        appendLine("Bu bölüm yalnızca izin/yapılandırma risk denetimidir; sistem ve mağaza kaynaklı APK'lar cihaz taramasında ayrıca SHA-256 + YARA-X kontrolünden geçer.")
        appendLine("Doğrulanmış tehdit kararı yalnızca güvenilir tehdit listesindeki tam SHA-256 eşleşmesiyle verilir. İzin/yapılandırma puanı ve YARA inceleme sinyali tek başına tehdit hükmü değildir.")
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
        val packages = try {
            installedPackages(packageManager)
        } catch (_: Exception) {
            return InstalledAppAuditReport(
                totalApps = 0,
                highRiskCount = 0,
                reviewCount = 0,
                clearCount = 0,
                errorCount = 1,
                elapsedMillis = (SystemClock.elapsedRealtime() - started).coerceAtLeast(0L),
                findings = emptyList(),
                visibleAppsCount = 0,
                inventoryComplete = false
            )
        }
        var errors = 0
        var ownPackageSkipped = 0
        var unclassifiedPackages = 0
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
            val packageName = info.packageName ?: run {
                unclassifiedPackages++
                return@forEach
            }
            if (packageName == context.packageName) {
                ownPackageSkipped++
                return@forEach
            }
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
            cancelled = cancelled,
            visibleAppsCount = packages.size,
            ownPackageSkipped = ownPackageSkipped,
            unclassifiedPackages = unclassifiedPackages,
            inventoryComplete = true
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
