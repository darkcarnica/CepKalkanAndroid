package com.example.cepkalkan

import android.Manifest
import android.app.Activity
import android.app.ActivityManager
import android.app.AlertDialog
import android.content.BroadcastReceiver
import android.content.Context
import android.content.Intent
import android.content.IntentFilter
import android.content.pm.PackageManager
import android.graphics.Color
import android.graphics.Typeface
import android.graphics.drawable.GradientDrawable
import android.net.Uri
import android.net.VpnService
import android.text.InputType
import android.os.Build
import android.os.Bundle
import android.os.Environment
import android.provider.Settings
import android.provider.DocumentsContract
import android.view.Gravity
import android.view.View
import android.widget.Button
import android.widget.EditText
import android.widget.LinearLayout
import android.widget.ImageView
import android.widget.ProgressBar
import android.widget.ScrollView
import android.widget.TextView
import android.widget.Toast
import androidx.core.content.ContextCompat
import androidx.work.Constraints
import androidx.work.ExistingPeriodicWorkPolicy
import androidx.work.NetworkType
import androidx.work.PeriodicWorkRequestBuilder
import androidx.work.WorkManager
import java.io.ByteArrayOutputStream
import java.io.File
import java.io.FileOutputStream
import java.security.MessageDigest
import java.util.concurrent.Executors
import java.util.concurrent.Future
import java.util.concurrent.TimeUnit
import java.util.zip.ZipFile

class MainActivity : Activity() {
    private val executor = Executors.newSingleThreadExecutor()
    private val databaseExecutor = Executors.newSingleThreadExecutor()
    private val auditExecutor = Executors.newSingleThreadExecutor()
    private val taskExecutor = Executors.newSingleThreadExecutor()
    private data class QuarantineCopy(val threat: ConfirmedThreatFile, val storedFile: File)
    @Volatile private var bilgeNativeHandle: Long = 0L
    @Volatile private var bilgeTaskClassifier: BilgeTaskClassifier? = null
    @Volatile private var bilgeDownloadFuture: Future<*>? = null
    @Volatile private var isBilgeBusy = false
    private lateinit var status: TextView
    private lateinit var totalValue: TextView
    private lateinit var filesValue: TextView
    private lateinit var matchValue: TextView
    private lateinit var details: TextView
    private lateinit var databaseStatusText: TextView
    private lateinit var protectionStatusLabel: TextView
    private lateinit var protectionStatusSub: TextView
    private lateinit var messageStatusBadge: TextView
    private lateinit var downloadStatusBadge: TextView
    private lateinit var dnsStatusBadge: TextView
    private lateinit var homeMessageStatusBadge: TextView
    private lateinit var homeDownloadStatusBadge: TextView
    private lateinit var homeDnsStatusBadge: TextView
    private lateinit var scanButton: Button
    private lateinit var scanModeButton: Button
    private var deepScanEnabled = false
    private var activeScanMode = DeviceScanMode.QUICK
    private lateinit var cancelButton: Button
    private lateinit var progressBar: ProgressBar
    private lateinit var progressDetails: TextView
    private lateinit var taskCommandInput: EditText
    private lateinit var bilgeStatusText: TextView
    private lateinit var bilgeModelButton: Button
    @Volatile private var cancelRequested = false
    private var isScanning = false
    private var scanStatusReceiverRegistered = false
    private var pendingThreatOverlayEnable = false
    private var pendingScanStart: Pair<DeviceScanMode, Boolean>? = null
    private val scanStatusReceiver = object : BroadcastReceiver() {
        override fun onReceive(context: Context, intent: Intent?) {
            intent ?: return
            when (intent.action) {
                ScanForegroundService.ACTION_PROGRESS -> {
                    val mode = runCatching {
                        DeviceScanMode.valueOf(intent.getStringExtra(ScanForegroundService.EXTRA_MODE) ?: DeviceScanMode.QUICK.name)
                    }.getOrDefault(DeviceScanMode.QUICK)
                    activeScanMode = mode
                    if (!isScanning) {
                        showScanRunningUi(mode, intent.getStringExtra(ScanForegroundService.EXTRA_PROGRESS_TEXT).orEmpty(), false)
                    }
                    val stage = runCatching {
                        DeviceScanStage.valueOf(intent.getStringExtra(ScanForegroundService.EXTRA_STAGE) ?: DeviceScanStage.SCANNING.name)
                    }.getOrDefault(DeviceScanStage.SCANNING)
                    updateProgress(
                        DeviceScanProgress(
                            stage = stage,
                            filesDone = intent.getIntExtra("filesDone", 0),
                            totalFiles = 0,
                            bytesDone = intent.getLongExtra("bytesDone", 0L),
                            totalBytes = 0L,
                            percent = null,
                            bytesPerSecond = intent.getLongExtra("bytesPerSecond", 0L),
                            filesPerSecond = intent.getLongExtra("filesPerSecond", 0L),
                            cpuPercentTotal = intent.getIntExtra("cpuPercentTotal", 0),
                            cpuPercentOneCore = intent.getIntExtra("cpuPercentOneCore", 0),
                            memoryPssMb = intent.getIntExtra("memoryPssMb", 0),
                            memoryPercentRam = intent.getIntExtra("memoryPercentRam", 0),
                            cpuCores = intent.getIntExtra("cpuCores", 1).coerceAtLeast(1),
                            etaMillis = null,
                            elapsedMillis = intent.getLongExtra("elapsedMillis", 0L),
                            appsDone = intent.getIntExtra("appsDone", 0),
                            appsTotal = intent.getIntExtra("appsTotal", 0),
                            workerCount = intent.getIntExtra("workerCount", 1),
                            hashBufferMb = intent.getIntExtra("hashBufferMb", 2),
                            memoryBudgetPercent = intent.getIntExtra("memoryBudgetPercent", ScanTuning.MEMORY_BUDGET_PERCENT),
                            apkPathsDiscovered = intent.getIntExtra("apkPathsDiscovered", 0),
                            apkPathsProcessed = intent.getIntExtra("apkPathsProcessed", 0),
                            apkPathsSha256Verified = intent.getIntExtra("apkPathsSha256Verified", 0),
                            filesSha256Verified = intent.getIntExtra("filesSha256Verified", 0),
                            yaraFilesScanned = intent.getIntExtra("yaraFilesScanned", 0),
                            yaraCacheHits = intent.getIntExtra("yaraCacheHits", 0),
                            yaraFilesInProgress = intent.getIntExtra("yaraFilesInProgress", 0),
                            yaraArchiveEntriesScanned = intent.getIntExtra("yaraArchiveEntriesScanned", 0),
                            yaraBytesProcessed = intent.getLongExtra("yaraBytesProcessed", 0L)
                        )
                    )
                }
                ScanForegroundService.ACTION_PHASE -> {
                    val message = intent.getStringExtra(ScanForegroundService.EXTRA_PROGRESS_TEXT).orEmpty()
                    if (message.isNotBlank()) {
                        isScanning = true
                        status.text = message
                        progressDetails.text = message
                    }
                }
                ScanForegroundService.ACTION_COMPLETED -> {
                    ScanForegroundService.consumeCompletedResult(this@MainActivity)?.let(::applyCompletedScan)
                }
            }
        }
    }
    private var pendingRestoreFile: File? = null
    @Volatile private var isThreatUpdateRunning = false
    private var pendingDownloadProtectionStart = false
    private var pendingDownloadProtectionAfterStorage = false
    private var pendingAutoScanEnable = false
    private var pendingSmartScanStart = false
    @Volatile private var isAppAuditRunning = false

    private data class ApkInspectionResult(
        val report: String,
        val threatMatch: Boolean,
        val hash: String,
        val fileName: String
    )

    // Çeri theme palette. Theme choice is local and does not affect scan policy.
    private var lightTheme = false
    private var bg = Color.rgb(8, 8, 9)
    private var panel = Color.rgb(23, 23, 25)
    private var mint = Color.rgb(0, 185, 72)
    private var muted = Color.rgb(160, 160, 168)
    private var white = Color.rgb(245, 245, 247)
    private var surface = Color.rgb(19, 19, 21)
    private var surfaceStroke = Color.rgb(49, 49, 53)

    private fun currentThemeMode(): String {
        val prefs = getSharedPreferences(SCAN_SETTINGS, MODE_PRIVATE)
        return prefs.getString(KEY_THEME_MODE, null)
            ?: if (prefs.getBoolean(KEY_LIGHT_THEME, false)) "light" else "dark"
    }

    private fun applyThemePalette() {
        val mode = currentThemeMode()
        val systemNight = (resources.configuration.uiMode and
            android.content.res.Configuration.UI_MODE_NIGHT_MASK) ==
            android.content.res.Configuration.UI_MODE_NIGHT_YES
        lightTheme = when (mode) {
            "light" -> true
            "system" -> !systemNight
            else -> false
        }
        bg = if (lightTheme) Color.rgb(246, 247, 250) else Color.rgb(8, 8, 9)
        panel = if (lightTheme) Color.WHITE else Color.rgb(23, 23, 25)
        mint = if (lightTheme) Color.rgb(0, 145, 61) else Color.rgb(0, 185, 72)
        muted = if (lightTheme) Color.rgb(91, 96, 106) else Color.rgb(160, 160, 168)
        white = if (lightTheme) Color.rgb(23, 24, 28) else Color.rgb(245, 245, 247)
        surface = if (lightTheme) Color.WHITE else Color.rgb(19, 19, 21)
        surfaceStroke = if (lightTheme) Color.rgb(226, 227, 232) else Color.rgb(49, 49, 53)
    }

    private fun setThemeMode(mode: String) {
        getSharedPreferences(SCAN_SETTINGS, MODE_PRIVATE).edit()
            .putString(KEY_THEME_MODE, mode)
            .putBoolean(KEY_LIGHT_THEME, mode == "light")
            .apply()
        recreate()
    }

    override fun onCreate(savedInstanceState: Bundle?) {
        super.onCreate(savedInstanceState)
        applyThemePalette()
        deepScanEnabled = getSharedPreferences(SCAN_SETTINGS, MODE_PRIVATE).getBoolean(KEY_DEEP_SCAN, false)
        buildDashboard()
        scheduleThreatDatabaseUpdates()
        refreshThreatDatabase(force = false)
        handleSharedUrl(intent)
        if (automaticScansEnabled() && hasStorageAccess()) {
            scheduleAutomaticScans()
        }
    }

    private fun buildDashboard() {
        val screenWidthDp = resources.configuration.screenWidthDp.coerceAtLeast(1)
        val contentWidthDp = CeriResponsiveLayout.contentWidthDp(screenWidthDp)
        val horizontalInsetDp = CeriResponsiveLayout.horizontalInsetDp(screenWidthDp)

        window.statusBarColor = bg
        window.navigationBarColor = bg
        if (Build.VERSION.SDK_INT >= 23) {
            window.decorView.systemUiVisibility = if (lightTheme) {
                View.SYSTEM_UI_FLAG_LIGHT_STATUS_BAR or View.SYSTEM_UI_FLAG_LIGHT_NAVIGATION_BAR
            } else 0
        }

        val root = LinearLayout(this).apply {
            orientation = LinearLayout.VERTICAL
            setPadding(dp(horizontalInsetDp), dp(8), dp(horizontalInsetDp), dp(8))
            setBackgroundColor(bg)
        }

        // Çeri ana ekranı: metin ve durum kartları; dekoratif görsel kullanılmaz.
        val header = LinearLayout(this).apply {
            orientation = LinearLayout.HORIZONTAL
            gravity = Gravity.CENTER_VERTICAL
        }
        val brand = label("Çeri", 25f, white, true).apply {
            includeFontPadding = false
        }
        val brandCopy = LinearLayout(this).apply {
            orientation = LinearLayout.VERTICAL
            addView(brand)
            addView(label("GÜVENLİK MERKEZİ", 13f, muted, true))
        }
        header.addView(brandCopy, LinearLayout.LayoutParams(0, -2, 1f))

        fun headerAction(caption: String, action: () -> Unit): TextView =
            label(caption, 14f, white, true).apply {
                gravity = Gravity.CENTER
                setPadding(dp(13), dp(11), dp(13), dp(11))
                minHeight = dp(46)
                minimumHeight = dp(46)
                background = rounded(panel, 12, surfaceStroke)
                isClickable = true
                isFocusable = true
                setOnClickListener { action() }
            }

        header.addView(headerAction("Rapor") { showFullScanReport() },
            LinearLayout.LayoutParams(-2, -2).apply { rightMargin = dp(7) })
        header.addView(headerAction("Ayarlar") { showSettingsDialog() },
            LinearLayout.LayoutParams(-2, -2))
        root.addView(header, LinearLayout.LayoutParams(-1, -2))

        val page = LinearLayout(this).apply {
            orientation = LinearLayout.VERTICAL
            setPadding(0, dp(8), 0, dp(12))
        }

        fun sectionTitle(title: String, subtitle: String? = null) {
            page.addView(label(title, 20f, white, true).apply {
                includeFontPadding = false
            })
            if (!subtitle.isNullOrBlank()) {
                page.addView(space(3))
                page.addView(label(subtitle, 14f, muted, false).apply {
                    setLineSpacing(dp(2).toFloat(), 1f)
                })
            }
            page.addView(space(10))
        }

        fun makeCard(): LinearLayout = LinearLayout(this).apply {
            orientation = LinearLayout.VERTICAL
            setPadding(dp(16), dp(15), dp(16), dp(15))
            background = rounded(panel, 18, surfaceStroke)
        }

        // Cihaz durumu: ilk tarama yapılmadan temiz veya korumalı sonucu gösterilmez.
        val deviceCard = makeCard()
        deviceCard.addView(label("CİHAZ DURUMU", 13f, mint, true))
        deviceCard.addView(space(7))
        val lastSuccessfulScan = getSharedPreferences(SCAN_SETTINGS, MODE_PRIVATE)
            .getLong(KEY_LAST_SCAN_AT, 0L)
        protectionStatusLabel = label(
            if (lastSuccessfulScan > 0L) "Son tarama kaydı var" else "İlk kontrol bekleniyor",
            24f, white, true
        ).apply {
            maxLines = 2
            setLineSpacing(dp(2).toFloat(), 1f)
        }
        protectionStatusSub = label(
            if (lastSuccessfulScan > 0L) {
                "Son başarılı tam tarama: " + formatLastScan(lastSuccessfulScan) +
                    ". Güncel kapsamı doğrulamak için yeni tarama başlat."
            } else {
                "Henüz tamamlanmış bir tarama kaydı yok. Cihazın erişilebilir kapsamını kontrol ederek başla."
            },
            15f, muted, false
        ).apply {
            maxLines = 6
            setLineSpacing(dp(3).toFloat(), 1f)
        }
        deviceCard.addView(protectionStatusLabel)
        deviceCard.addView(space(6))
        deviceCard.addView(protectionStatusSub)
        page.addView(deviceCard, LinearLayout.LayoutParams(-1, -2))
        page.addView(space(14))

        // Tarama alanı: iki mod ve büyük, belirgin ana eylem.
        val scanCard = makeCard()
        scanCard.addView(label("CİHAZ TARAMASI", 13f, mint, true))
        scanCard.addView(space(5))
        scanCard.addView(label("Tehditleri kanıtla. Güvenli uygulamaları suçlama.", 19f, white, true).apply {
            setLineSpacing(dp(2).toFloat(), 1f)
        })
        scanCard.addView(space(5))
        scanCard.addView(label(
            "Hızlı tarama öncelikli alanları kontrol eder. Derin tarama, erişilebilen depolama dosyalarını ve kurulu APK kaynaklarını daha kapsamlı inceler.",
            14f, muted, false
        ).apply { setLineSpacing(dp(3).toFloat(), 1f) })

        scanModeButton = Button(this).apply {
            textSize = 15f
            isAllCaps = false
            minHeight = dp(50)
            minimumHeight = dp(50)
            setPadding(dp(10), dp(7), dp(10), dp(7))
            setTextColor(white)
            background = rounded(surface, 12, surfaceStroke)
            setOnClickListener {
                if (!isScanning) {
                    deepScanEnabled = !deepScanEnabled
                    getSharedPreferences(SCAN_SETTINGS, MODE_PRIVATE).edit()
                        .putBoolean(KEY_DEEP_SCAN, deepScanEnabled).apply()
                    updateScanModeButton()
                    progressDetails.text = if (deepScanEnabled) {
                        "Derin tarama seçildi. Erişilebilir dosyalar ve kurulu APK kaynakları denetlenecek."
                    } else {
                        "Hızlı tarama seçildi. Öncelikli dosyalar ve uygulamalar denetlenecek."
                    }
                }
            }
        }
        scanCard.addView(space(11))
        scanCard.addView(scanModeButton, LinearLayout.LayoutParams(-1, -2))
        updateScanModeButton()

        scanButton = Button(this).apply {
            text = "Akıllı taramayı başlat"
            textSize = 18f
            isAllCaps = false
            minHeight = dp(58)
            minimumHeight = dp(58)
            setPadding(dp(10), dp(8), dp(10), dp(8))
            setTextColor(Color.WHITE)
            typeface = Typeface.DEFAULT_BOLD
            maxLines = 2
            background = rounded(Color.rgb(0, 153, 62), 14)
            setOnClickListener { startSmartScan() }
        }
        scanCard.addView(space(9))
        scanCard.addView(scanButton, LinearLayout.LayoutParams(-1, -2))

        status = label("Tarama başlatılmaya hazır.", 14f, muted, false)
        scanCard.addView(space(9))
        scanCard.addView(status)

        progressBar = ProgressBar(this, null, android.R.attr.progressBarStyleHorizontal).apply {
            max = 100
            progress = 0
            progressTintList = android.content.res.ColorStateList.valueOf(mint)
            progressBackgroundTintList = android.content.res.ColorStateList.valueOf(surfaceStroke)
            visibility = View.GONE
        }
        scanCard.addView(space(7))
        scanCard.addView(progressBar, LinearLayout.LayoutParams(-1, dp(6)))
        progressDetails = label(
            "Tarama bitene kadar erişilemeyen veya atlanan içerikler temiz kabul edilmez.",
            14f, muted, false
        ).apply {
            maxLines = 8
            setLineSpacing(dp(2).toFloat(), 1f)
        }
        scanCard.addView(space(5))
        scanCard.addView(progressDetails)

        cancelButton = Button(this).apply {
            text = "Taramayı durdur"
            textSize = 15f
            isAllCaps = false
            minHeight = 0
            minimumHeight = 0
            setTextColor(Color.WHITE)
            background = rounded(Color.rgb(145, 43, 50), 12)
            visibility = View.GONE
            setOnClickListener {
                ScanForegroundService.requestStop(this@MainActivity)
                text = "Durdurma isteği gönderildi…"
                isEnabled = false
                status.text = "Tarama güvenli şekilde durduruluyor…"
            }
        }
        scanCard.addView(space(6))
        cancelButton.minHeight = dp(48)
        cancelButton.minimumHeight = dp(48)
        scanCard.addView(cancelButton, LinearLayout.LayoutParams(-1, -2))
        page.addView(scanCard, LinearLayout.LayoutParams(-1, -2))
        page.addView(space(17))

        sectionTitle("Koruma durumu", "Her koruma özelliğinin gerçek çalışma durumu aşağıda gösterilir.")
        val protectionCard = makeCard()

        homeMessageStatusBadge = label(messageProtectionStatus(), 14f, mint, true).apply {
            gravity = Gravity.CENTER
            setPadding(dp(9), dp(8), dp(9), dp(8))
            background = rounded(surface, 10, surfaceStroke)
        }
        val downloadIsRunning = DownloadProtectionService.isRunning(this)
        homeDownloadStatusBadge = label(
            if (downloadIsRunning) "Açık" else "Kapalı", 14f,
            if (downloadIsRunning) mint else muted, true
        ).apply {
            gravity = Gravity.CENTER
            setPadding(dp(12), dp(8), dp(12), dp(8))
            background = rounded(surface, 10, surfaceStroke)
        }
        val dnsIsRunning = LocalDnsFilterVpnService.isRunning(this)
        homeDnsStatusBadge = label(
            if (dnsIsRunning) "Açık" else "Kapalı", 14f,
            if (dnsIsRunning) mint else muted, true
        ).apply {
            gravity = Gravity.CENTER
            setPadding(dp(12), dp(8), dp(12), dp(8))
            background = rounded(surface, 10, surfaceStroke)
        }

        fun protectionRow(
            title: String,
            subtitle: String,
            badge: TextView,
            action: () -> Unit
        ) {
            val row = LinearLayout(this).apply {
                orientation = LinearLayout.HORIZONTAL
                gravity = Gravity.CENTER_VERTICAL
                setPadding(0, dp(9), 0, dp(9))
                isClickable = true
                isFocusable = true
                setOnClickListener { action() }
            }
            val copy = LinearLayout(this).apply {
                orientation = LinearLayout.VERTICAL
                addView(label(title, 16f, white, true))
                addView(space(3))
                addView(label(subtitle, 14f, muted, false).apply {
                    maxLines = if (contentWidthDp < 360) 3 else 2
                    setLineSpacing(dp(2).toFloat(), 1f)
                })
            }
            badge.maxWidth = dp(CeriResponsiveLayout.protectionBadgeMaxWidthDp(contentWidthDp))
            row.addView(copy, LinearLayout.LayoutParams(0, -2, 1f))
            row.addView(spaceView(8))
            row.addView(badge, LinearLayout.LayoutParams(-2, -2))
            protectionCard.addView(row)
        }

        protectionRow(
            "Mesaj ve SMS denetimi",
            "Mesajı veya şüpheli içeriği kullanıcı isteğiyle incele.",
            homeMessageStatusBadge
        ) { promptMessageCheck() }
        protectionCard.addView(View(this).apply { setBackgroundColor(surfaceStroke) },
            LinearLayout.LayoutParams(-1, dp(1)))
        protectionRow(
            "İndirme koruması",
            "İndirilen dosyaların izlenme durumunu yönet.",
            homeDownloadStatusBadge
        ) {
            toggleDownloadProtection()
            window.decorView.postDelayed({ refreshProtectionBadges() }, 1000L)
        }
        protectionCard.addView(View(this).apply { setBackgroundColor(surfaceStroke) },
            LinearLayout.LayoutParams(-1, dp(1)))
        protectionRow(
            "Güvenli gezinme · DNS",
            "Yerel alan adı korumasının durumunu yönet.",
            homeDnsStatusBadge
        ) {
            toggleLocalDnsFilter()
            window.decorView.postDelayed({ refreshProtectionBadges() }, 1200L)
        }
        page.addView(protectionCard, LinearLayout.LayoutParams(-1, -2))
        page.addView(space(17))

        sectionTitle("Kısayollar", "Sık kullanılan güvenlik araçlarına doğrudan ulaş.")
        fun shortcutCard(title: String, subtitle: String, action: () -> Unit): LinearLayout {
            val card = makeCard().apply {
                setPadding(dp(14), dp(14), dp(12), dp(14))
                isClickable = true
                isFocusable = true
                setOnClickListener { action() }
            }
            card.addView(label(title, 17f, white, true).apply { maxLines = 2 })
            card.addView(space(5))
            card.addView(label(subtitle, 14f, muted, false).apply {
                maxLines = 3
                setLineSpacing(dp(2).toFloat(), 1f)
            })
            card.addView(space(7))
            card.addView(label("Aç  ›", 14f, mint, true))
            return card
        }
        fun shortcutRow(left: View, right: View) {
            if (CeriResponsiveLayout.shortcutColumns(contentWidthDp) == 1) {
                page.addView(left, LinearLayout.LayoutParams(-1, -2))
                page.addView(space(9))
                page.addView(right, LinearLayout.LayoutParams(-1, -2))
            } else {
                val row = LinearLayout(this).apply {
                    orientation = LinearLayout.HORIZONTAL
                    gravity = Gravity.TOP
                }
                row.addView(left, LinearLayout.LayoutParams(0, -2, 1f))
                row.addView(spaceView(9))
                row.addView(right, LinearLayout.LayoutParams(0, -1, 1f))
                page.addView(row, LinearLayout.LayoutParams(-1, -2))
            }
            page.addView(space(9))
        }
        shortcutRow(
            shortcutCard("Uygulama denetimi", "Yüklü uygulamaların paket, izin ve imza bilgileri.") {
                runInstalledAppAudit()
            },
            shortcutCard("Wi-Fi güvenliği", "Bağlı ağın güvenlik ayarlarını incele.") {
                inspectWifiSecurity()
            }
        )
        shortcutRow(
            shortcutCard("Bağlantı kontrolü", "Şüpheli bir URL veya alan adını denetle.") {
                promptUrlCheck()
            },
            shortcutCard("YARA-X kuralları", "Kural durumunu ve kendi kendini sınama sonucunu gör.") {
                runYaraSelfTest()
            }
        )

        sectionTitle("Son tarama raporu", "Kapsam ve sonuç ayrıntılarını açmak için rapora dokun.")
        val reportCard = makeCard().apply {
            isClickable = true
            isFocusable = true
            setOnClickListener { showFullScanReport() }
        }
        details = label(
            "Henüz tarama raporu yok. İlk taramadan sonra incelenen kapsam ve bulgular burada görünür.",
            14f, white, false
        ).apply {
            maxLines = 5
            ellipsize = android.text.TextUtils.TruncateAt.END
            setLineSpacing(dp(3).toFloat(), 1f)
        }
        reportCard.addView(details)
        reportCard.addView(space(12))
        fun statColumn(caption: String, value: TextView): LinearLayout {
            val column = LinearLayout(this).apply {
                orientation = LinearLayout.VERTICAL
                addView(label(caption, 13f, muted, true))
                addView(space(4))
                addView(value)
            }
            return column
        }
        totalValue = label("—", 18f, white, true)
        filesValue = label("—", 18f, white, true)
        matchValue = label("—", 18f, mint, true)
        if (CeriResponsiveLayout.reportStatColumns(contentWidthDp) == 2) {
            val firstRow = LinearLayout(this).apply {
                orientation = LinearLayout.HORIZONTAL
                gravity = Gravity.CENTER_VERTICAL
            }
            firstRow.addView(statColumn("Okunan veri", totalValue), LinearLayout.LayoutParams(0, -2, 1f))
            firstRow.addView(statColumn("İncelenen dosya", filesValue), LinearLayout.LayoutParams(0, -2, 1f))
            reportCard.addView(firstRow)
            reportCard.addView(space(9))
            reportCard.addView(statColumn("Eşleşme", matchValue))
        } else {
            val stats = LinearLayout(this).apply {
                orientation = LinearLayout.HORIZONTAL
                gravity = Gravity.CENTER_VERTICAL
            }
            stats.addView(statColumn("Okunan veri", totalValue), LinearLayout.LayoutParams(0, -2, 1f))
            stats.addView(statColumn("İncelenen dosya", filesValue), LinearLayout.LayoutParams(0, -2, 1f))
            stats.addView(statColumn("Eşleşme", matchValue), LinearLayout.LayoutParams(0, -2, 1f))
            reportCard.addView(stats)
        }
        reportCard.addView(space(9))
        reportCard.addView(label("Tam raporu aç  ›", 14f, mint, true))
        page.addView(reportCard, LinearLayout.LayoutParams(-1, -2))

        val scroll = ScrollView(this).apply {
            isFillViewport = false
            clipToPadding = false
            addView(page, android.view.ViewGroup.LayoutParams(-1, -2))
        }
        root.addView(scroll, LinearLayout.LayoutParams(-1, 0, 1f))

        val bottomNav = LinearLayout(this).apply {
            orientation = LinearLayout.HORIZONTAL
            gravity = Gravity.CENTER
            setPadding(dp(4), dp(4), dp(4), dp(4))
            background = rounded(panel, 15, surfaceStroke)
        }
        fun navItem(title: String, action: () -> Unit): TextView =
            label(title, 13.5f, muted, true).apply {
                gravity = Gravity.CENTER
                maxLines = 2
                minHeight = dp(54)
                setPadding(dp(3), dp(8), dp(3), dp(8))
                isClickable = true
                isFocusable = true
                setOnClickListener { action() }
            }
        bottomNav.addView(navItem("Ana sayfa") { scroll.smoothScrollTo(0, 0) },
            LinearLayout.LayoutParams(0, -2, 1f))
        bottomNav.addView(navItem("Bulgular") { showFullScanReport() },
            LinearLayout.LayoutParams(0, -2, 1f))
        bottomNav.addView(navItem("Koruma") {
            AlertDialog.Builder(this@MainActivity)
                .setTitle("Çeri koruma durumu")
                .setMessage(
                    "Mesaj ve SMS: " + messageProtectionStatus() + "\n\n" +
                        "İndirme koruması: " +
                        (if (DownloadProtectionService.isRunning(this@MainActivity)) "Açık" else "Kapalı") + "\n\n" +
                        "Güvenli gezinme · DNS: " +
                        (if (LocalDnsFilterVpnService.isRunning(this@MainActivity)) "Açık" else "Kapalı") + "\n\n" +
                        "YARA-X bulguları tek başına kesin tehdit kararı değildir. Kesin tehdit için tam SHA-256 eşleşmesi gerekir."
                )
                .setPositiveButton("Ayarları aç") { _, _ -> showSettingsDialog() }
                .setNegativeButton("Kapat", null)
                .show()
        }, LinearLayout.LayoutParams(0, -2, 1f))
        bottomNav.addView(navItem("Ayarlar") { showSettingsDialog() },
            LinearLayout.LayoutParams(0, -2, 1f))
        root.addView(bottomNav, LinearLayout.LayoutParams(-1, -2))

        // Initialize settings-backed status fields for background update callbacks.
        buildSettingsContent()
        setContentView(root)
        refreshProtectionBadges()
    }

    private fun buildSettingsContent(): View {
        val contentWidthDp = CeriResponsiveLayout.contentWidthDp(resources.configuration.screenWidthDp)
        val content = LinearLayout(this).apply {
            orientation = LinearLayout.VERTICAL
            setPadding(dp(10), dp(5), dp(10), dp(8))
            setBackgroundColor(bg)
        }
        content.addView(label("GÖRÜNÜM", 14f, mint, true))
        val themeRow = LinearLayout(this).apply {
            orientation = LinearLayout.HORIZONTAL
            background = rounded(if (lightTheme) Color.rgb(241, 242, 245) else Color.rgb(37, 37, 40), 11)
            setPadding(dp(3), dp(3), dp(3), dp(3))
        }
        listOf("light" to "☼ Beyaz", "dark" to "☾ Siyah", "system" to "◐ Sistem").forEach { option ->
            val selected = currentThemeMode() == option.first
            val item = label(option.second, 14f, if (selected) Color.WHITE else muted, selected).apply {
                gravity = Gravity.CENTER
                setPadding(dp(2), dp(8), dp(2), dp(8))
                background = rounded(if (selected) mint else Color.TRANSPARENT, 9)
                setOnClickListener { setThemeMode(option.first) }
            }
            themeRow.addView(item, LinearLayout.LayoutParams(0, -2, 1f))
        }
        content.addView(themeRow, LinearLayout.LayoutParams(-1, -2))
        content.addView(space(7))
        content.addView(label("ARAÇLAR", 14f, mint, true))
        content.addView(space(3))

        val actions: List<Pair<String, () -> Unit>> = listOf(
            "TARA" to { startScan(if (deepScanEnabled) DeviceScanMode.DEEP else DeviceScanMode.QUICK) },
            "URL" to { promptUrlCheck() },
            "Wi-Fi" to { inspectWifiSecurity() },
            "MESAJ" to { promptMessageCheck() },
            "İNDİR." to { toggleDownloadProtection() },
            "DNS" to { toggleLocalDnsFilter() },
            "UYGUL." to { runInstalledAppAudit() },
            "TEHDİT" to { refreshThreatDatabase(force = true) },
            "RAPOR" to { showFullScanReport() },
            "YARA" to { chooseYaraRules() },
            "YARA TEST" to { runYaraSelfTest() },
            "WEB RİSK" to { promptWebRiskKey() },
            "ALAN ADI" to { chooseDomainList() },
            "APK" to { chooseApk() },
            "SHA" to { chooseHashList() },
            "KARANT." to { showQuarantine() },
            "UYARI" to { configureThreatOverlay() },
            "OTO.DERİN" to { toggleAutomaticScans() },
            "BİLGE" to { startActivity(Intent(this, CeriRagActivity::class.java)) }
        )
        val actionColumns = CeriResponsiveLayout.settingsActionColumns(contentWidthDp)
        actions.chunked(actionColumns).forEach { chunk ->
            val row = LinearLayout(this).apply {
                orientation = LinearLayout.HORIZONTAL
                gravity = Gravity.CENTER_VERTICAL
            }
            chunk.forEach { (title, action) ->
                val button = Button(this).apply {
                    text = title
                    textSize = 14f
                    isAllCaps = false
                    minHeight = dp(46)
                    minimumHeight = dp(46)
                    minWidth = 0
                    maxLines = 2
                    setPadding(dp(4), dp(4), dp(4), dp(4))
                    setTextColor(Color.rgb(225, 238, 249))
                    background = rounded(Color.rgb(24, 42, 62), 9, Color.rgb(53, 78, 104))
                    setOnClickListener { action() }
                }
                row.addView(
                    button,
                    LinearLayout.LayoutParams(0, -2, 1f).apply {
                        setMargins(dp(2), dp(2), dp(2), dp(2))
                    }
                )
            }
            repeat(actionColumns - chunk.size) {
                row.addView(View(this), LinearLayout.LayoutParams(0, dp(46), 1f))
            }
            content.addView(row)
        }
        content.addView(space(5))

        content.addView(label("GÖREV MERKEZİ", 14f, mint, true))
        content.addView(space(3))
        taskCommandInput = EditText(this).apply {
            hint = "Örn. Telefonumu derinlemesine tara"
            setHintTextColor(Color.rgb(111, 135, 159))
            setTextColor(white)
            textSize = 16f
            inputType = InputType.TYPE_CLASS_TEXT or InputType.TYPE_TEXT_FLAG_CAP_SENTENCES
            setSingleLine(true)
            setPadding(dp(9), dp(5), dp(9), dp(5))
            background = rounded(Color.rgb(9, 18, 31), 9, Color.rgb(54, 75, 99))
        }
        content.addView(taskCommandInput, LinearLayout.LayoutParams(-1, dp(48)))
        val runTaskButton = Button(this).apply {
            text = "GÖREVİ ÇALIŞTIR"
            textSize = 14f
            isAllCaps = false
            minHeight = 0
            minimumHeight = 0
            setTextColor(Color.rgb(6, 23, 34))
            background = rounded(mint, 9)
            setOnClickListener { executeTaskCommand(taskCommandInput.text?.toString().orEmpty()) }
        }
        content.addView(runTaskButton, LinearLayout.LayoutParams(-1, dp(46)))
        content.addView(space(5))

        val bilgeRow = LinearLayout(this).apply {
            orientation = LinearLayout.HORIZONTAL
            gravity = Gravity.CENTER_VERTICAL
        }
        bilgeRow.addView(label("B", 16f, Color.rgb(137, 198, 255), true).apply {
            gravity = Gravity.CENTER
            background = rounded(Color.rgb(31, 55, 80), 8)
        }, LinearLayout.LayoutParams(dp(25), dp(25)))
        bilgeStatusText = label(
            if (BilgeModelStore.modelExists(this)) "Bilge kurulu · kapalı"
            else "Bilge modeli kurulu değil",
            14f, muted, false
        ).apply { setPadding(dp(6), 0, dp(4), 0); maxLines = 2 }
        bilgeRow.addView(bilgeStatusText, LinearLayout.LayoutParams(0, -2, 1f))
        bilgeModelButton = Button(this).apply {
            text = if (BilgeModelStore.modelExists(this@MainActivity)) "MODELİ AÇ" else "MODELİ İNDİR"
            textSize = 14f
            isAllCaps = false
            minHeight = 0
            minimumHeight = 0
            setPadding(dp(6), dp(3), dp(6), dp(3))
            setTextColor(Color.rgb(210, 231, 247))
            background = rounded(Color.rgb(34, 54, 77), 8, Color.rgb(62, 94, 124))
            setOnClickListener { onBilgeModelButtonClicked() }
        }
        bilgeRow.addView(bilgeModelButton)
        content.addView(bilgeRow)
        content.addView(label(
            "Built with Bilge — https://bilge.gov.tr/license",
            14f, mint, true
        ).apply {
            setPadding(dp(31), dp(3), 0, 0)
            paintFlags = paintFlags or android.graphics.Paint.UNDERLINE_TEXT_FLAG
            contentDescription = "Built with Bilge lisans ve atıf bilgilerini aç"
            setOnClickListener {
                runCatching {
                    startActivity(Intent(Intent.ACTION_VIEW, Uri.parse("https://bilge.gov.tr/license")))
                }
            }
        })
        content.addView(space(5))

        databaseStatusText = label(
            ThreatHashStore.describe(filesDir) + " · " + DomainBlocklist.describe(this),
            13.5f, muted, false
        ).apply {
            maxLines = 2
            ellipsize = android.text.TextUtils.TruncateAt.END
            setOnClickListener {
                AlertDialog.Builder(this@MainActivity)
                    .setTitle("Tehdit kaynakları")
                    .setMessage(ThreatHashStore.describe(filesDir) + "\n\n" + DomainBlocklist.describe(this@MainActivity))
                    .setPositiveButton("Kapat", null)
                    .show()
            }
        }
        content.addView(databaseStatusText)
        content.addView(space(4))

        val badges = LinearLayout(this).apply {
            orientation = LinearLayout.HORIZONTAL
            gravity = Gravity.CENTER_VERTICAL
        }
        messageStatusBadge = label(messageProtectionStatus(), 13.5f, muted, false)
        downloadStatusBadge = label(
            if (DownloadProtectionService.isRunning(this)) "İNDİRME AÇIK" else "İNDİRME KAPALI",
            13.5f, muted, false
        )
        dnsStatusBadge = label(
            if (LocalDnsFilterVpnService.isRunning(this)) "DNS AÇIK" else "DNS KAPALI",
            13.5f, muted, false
        )
        badges.addView(messageStatusBadge, LinearLayout.LayoutParams(0, -2, 1f))
        badges.addView(downloadStatusBadge, LinearLayout.LayoutParams(0, -2, 1f))
        badges.addView(dnsStatusBadge, LinearLayout.LayoutParams(0, -2, 1f))
        content.addView(badges)
        return content
    }

    private fun showSettingsDialog() {
        val settingsScroll = ScrollView(this).apply {
            isFillViewport = false
            addView(buildSettingsContent(), android.widget.FrameLayout.LayoutParams(-1, -2))
        }
        AlertDialog.Builder(this)
            .setTitle("Ayarlar ve koruma araçları")
            .setView(settingsScroll)
            .setPositiveButton("Kapat", null)
            .show()
    }

    private fun showFullScanReport() {
        val reportText = TextView(this).apply {
            text = details.text
            setTextColor(Color.rgb(224, 235, 245))
            textSize = 14f
            setPadding(dp(16), dp(14), dp(16), dp(14))
            setTextIsSelectable(true)
            setLineSpacing(dp(2).toFloat(), 1f)
        }
        val reportScroll = ScrollView(this).apply { addView(reportText) }
        AlertDialog.Builder(this)
            .setTitle("Tam tarama raporu")
            .setView(reportScroll)
            .setPositiveButton("Kapat", null)
            .show()
    }

    private fun premiumCard(
        radius: Int,
        colors: IntArray,
        stroke: Int
    ): LinearLayout = LinearLayout(this).apply {
        orientation = LinearLayout.VERTICAL
        background = GradientDrawable(GradientDrawable.Orientation.TL_BR, colors).apply {
            cornerRadius = dp(radius).toFloat()
            setStroke(dp(1), stroke)
        }
        elevation = dp(2).toFloat()
        clipToOutline = true
    }

    private fun pill(value: String, foreground: Int, fill: Int): TextView =
        label(value, 8f, foreground, true).apply {
            gravity = Gravity.CENTER
            letterSpacing = 0.08f
            setPadding(dp(9), dp(7), dp(9), dp(7))
            background = rounded(fill, 24)
        }

    private fun featureTile(
        glyph: String,
        title: String,
        subtitle: String,
        badge: String,
        accent: Int,
        action: () -> Unit
    ): LinearLayout {
        val tile = card().apply {
            setPadding(dp(13), dp(12), dp(13), dp(11))
            background = rounded(Color.rgb(17, 29, 46), 19, Color.rgb(39, 57, 77))
            elevation = dp(1).toFloat()
            isClickable = true
            isFocusable = true
            setOnClickListener { action() }
        }
        val icon = label(glyph, 21f, accent, true).apply {
            gravity = Gravity.CENTER
            background = rounded(Color.rgb(28, 47, 67), 12)
        }
        tile.addView(icon, LinearLayout.LayoutParams(dp(36), dp(36)))
        tile.addView(space(7))
        tile.addView(label(title, 11.5f, white, true))
        tile.addView(space(3))
        tile.addView(label(subtitle, 9f, muted, false))
        tile.addView(space(5))
        tile.addView(label(badge, 8f, accent, true).apply {
            letterSpacing = 0.07f
        })
        return tile
    }

    private fun formatLastScan(timestamp: Long): String =
        java.text.SimpleDateFormat("dd MMM HH:mm", java.util.Locale("tr", "TR")).format(java.util.Date(timestamp))

    override fun onStart() {
        super.onStart()
        if (!scanStatusReceiverRegistered) {
            val filter = IntentFilter().apply {
                addAction(ScanForegroundService.ACTION_PROGRESS)
                addAction(ScanForegroundService.ACTION_PHASE)
                addAction(ScanForegroundService.ACTION_COMPLETED)
            }
            ContextCompat.registerReceiver(
                this,
                scanStatusReceiver,
                filter,
                ContextCompat.RECEIVER_NOT_EXPORTED
            )
            scanStatusReceiverRegistered = true
        }
    }

    override fun onStop() {
        if (scanStatusReceiverRegistered) {
            runCatching { unregisterReceiver(scanStatusReceiver) }
            scanStatusReceiverRegistered = false
        }
        super.onStop()
    }

    override fun onResume() {
        super.onResume()
        refreshProtectionBadges()
        if (::databaseStatusText.isInitialized) {
            databaseStatusText.text = ThreatHashStore.describe(filesDir) + "\n\n" + DomainBlocklist.describe(this)
        }
        if (::status.isInitialized) restoreScanSession()
    }

    private fun refreshProtectionBadges() {
        if (::homeMessageStatusBadge.isInitialized) {
            homeMessageStatusBadge.text = messageProtectionStatus()
        }
        if (::homeDownloadStatusBadge.isInitialized) {
            val running = DownloadProtectionService.isRunning(this)
            homeDownloadStatusBadge.text = if (running) "Açık" else "Kapalı"
            homeDownloadStatusBadge.setTextColor(if (running) mint else muted)
        }
        if (::homeDnsStatusBadge.isInitialized) {
            val running = LocalDnsFilterVpnService.isRunning(this)
            homeDnsStatusBadge.text = if (running) "Açık" else "Kapalı"
            homeDnsStatusBadge.setTextColor(if (running) mint else muted)
        }
        if (::messageStatusBadge.isInitialized) {
            messageStatusBadge.text = messageProtectionStatus()
        }
        if (::downloadStatusBadge.isInitialized) {
            downloadStatusBadge.text = if (DownloadProtectionService.isRunning(this)) "İZLENİYOR" else "KAPALI"
        }
        if (::dnsStatusBadge.isInitialized) {
            dnsStatusBadge.text = if (LocalDnsFilterVpnService.isRunning(this)) "ETKİN" else "KAPALI"
        }
    }

    private fun metricCard(title: String, initial: String, accent: Int): LinearLayout {
        val box = card().apply {
            setPadding(dp(12), dp(12), dp(10), dp(11))
            background = rounded(Color.rgb(16, 27, 43), 17, Color.rgb(38, 56, 76))
            elevation = dp(1).toFloat()
        }
        box.addView(label(title, 8f, accent, true).apply { letterSpacing = 0.08f })
        box.addView(space(8))
        box.addView(label(initial, 20f, white, true).apply {
            maxLines = 1
            includeFontPadding = false
        })
        return box
    }

    private fun addAction(parent: LinearLayout, title: String, subtitle: String, action: () -> Unit) {
        val row = LinearLayout(this).apply {
            orientation = LinearLayout.HORIZONTAL
            gravity = Gravity.CENTER_VERTICAL
            setPadding(dp(14), dp(12), dp(13), dp(12))
            background = rounded(Color.rgb(16, 27, 43), 15, Color.rgb(38, 56, 76))
            isClickable = true
            isFocusable = true
            setOnClickListener { action() }
        }
        val copy = LinearLayout(this).apply {
            orientation = LinearLayout.VERTICAL
            addView(label(title, 11f, white, true))
            addView(space(3))
            addView(label(subtitle, 9.5f, muted, false))
        }
        row.addView(copy, LinearLayout.LayoutParams(0, -2, 1f))
        row.addView(label("›", 22f, mint, true).apply { gravity = Gravity.CENTER })
        parent.addView(row, LinearLayout.LayoutParams(-1, -2).apply { bottomMargin = dp(7) })
    }

    private fun configureThreatOverlay() {
        val systemPermissionGranted = Build.VERSION.SDK_INT < 23 || Settings.canDrawOverlays(this)
        if (ThreatAlertOverlay.isEnabled(this) && systemPermissionGranted) {
            AlertDialog.Builder(this)
                .setTitle("Üst katman tehdit uyarısı")
                .setMessage("Çeri şu anda yalnızca doğrulanmış SHA-256 tehdit eşleşmelerinde diğer uygulamaların üzerinde uyarı gösterebilir. Bu özelliği kapatmak ister misin?")
                .setNegativeButton("Vazgeç", null)
                .setPositiveButton("Kapat") { _, _ ->
                    ThreatAlertOverlay.setEnabled(this, false)
                    Toast.makeText(this, "Üst katman uyarısı kapatıldı.", Toast.LENGTH_SHORT).show()
                }
                .show()
            return
        }
        if (!systemPermissionGranted) {
            ThreatAlertOverlay.setEnabled(this, false)
        }
        if (systemPermissionGranted) {
            ThreatAlertOverlay.setEnabled(this, true)
            Toast.makeText(this, "Doğrulanmış tehdit üst uyarısı açıldı.", Toast.LENGTH_LONG).show()
            return
        }
        AlertDialog.Builder(this)
            .setTitle("Diğer uygulamaların üzerinde uyarı")
            .setMessage(
                "Android, diğer uygulamaların üzerinde pencere göstermek için özel izin ister. " +
                    "Çeri bu özelliği yalnızca doğrulanmış SHA-256 tehdit eşleşmesinde kullanır; " +
                    "YARA inceleme bulguları veya sıradan izin riskleri için üst pencere açmaz. " +
                    "İzin vermezsen normal bildirimler çalışmaya devam eder."
            )
            .setNegativeButton("Şimdi değil", null)
            .setPositiveButton("Android ayarlarını aç") { _, _ ->
                pendingThreatOverlayEnable = true
                runCatching {
                    startActivityForResult(
                        Intent(Settings.ACTION_MANAGE_OVERLAY_PERMISSION, Uri.parse("package:$packageName")),
                        REQ_OVERLAY
                    )
                }.onFailure {
                    pendingThreatOverlayEnable = false
                    details.text = "Android üst katman izin ekranı açılamadı: " + (it.message ?: it.javaClass.simpleName)
                }
            }
            .show()
    }

    private fun showAccessExplanation() {
        val message = if (Build.VERSION.SDK_INT >= 30) {
            "Otomatik tarama için Android'in 'Tüm dosyalara erişim' izni gerekiyor. Bu izin, bağlı SD kartın erişilebilir dosyalarını da taramamızı sağlar; Android/data ve diğer uygulamaların özel verilerine erişim vermez. İzin ekranında Çeri için erişimi aç."
        } else {
            "Otomatik tarama için paylaşılan depolama okuma izni gerekiyor."
        }
        AlertDialog.Builder(this)
            .setTitle("Çeri için depolama erişimi")
            .setMessage(message)
            .setNegativeButton("Şimdi değil") { _, _ -> pendingDownloadProtectionAfterStorage = false }
            .setPositiveButton("İzin ekranını aç") { _, _ -> requestStorageAccess() }
            .setOnCancelListener { pendingDownloadProtectionAfterStorage = false }
            .show()
    }

    private fun requestStorageAccess() {
        if (Build.VERSION.SDK_INT >= 30) {
            try {
                startActivityForResult(Intent(Settings.ACTION_MANAGE_APP_ALL_FILES_ACCESS_PERMISSION,
                    Uri.parse("package:$packageName")), REQ_STORAGE)
            } catch (_: Exception) {
                startActivityForResult(Intent(Settings.ACTION_MANAGE_ALL_FILES_ACCESS_PERMISSION), REQ_STORAGE)
            }
        } else if (checkSelfPermission(Manifest.permission.READ_EXTERNAL_STORAGE) != PackageManager.PERMISSION_GRANTED) {
            requestPermissions(arrayOf(Manifest.permission.READ_EXTERNAL_STORAGE), REQ_LEGACY_STORAGE)
        } else {
            if (automaticScansEnabled()) scheduleAutomaticScans()
            startScan()
        }
    }

    private fun hasStorageAccess(): Boolean = if (Build.VERSION.SDK_INT >= 30) {
        Environment.isExternalStorageManager()
    } else {
        checkSelfPermission(Manifest.permission.READ_EXTERNAL_STORAGE) == PackageManager.PERMISSION_GRANTED
    }

    @Deprecated("Activity result compatibility")
    override fun onActivityResult(requestCode: Int, resultCode: Int, data: Intent?) {
        super.onActivityResult(requestCode, resultCode, data)
        if (requestCode == REQ_OVERLAY) {
            val granted = Build.VERSION.SDK_INT < 23 || Settings.canDrawOverlays(this)
            if (pendingThreatOverlayEnable && granted) {
                ThreatAlertOverlay.setEnabled(this, true)
                Toast.makeText(this, "Doğrulanmış tehdit üst uyarısı açıldı.", Toast.LENGTH_LONG).show()
            } else if (pendingThreatOverlayEnable) {
                Toast.makeText(this, "Üst katman izni verilmedi; tehditler normal bildirimle gösterilir.", Toast.LENGTH_LONG).show()
            }
            pendingThreatOverlayEnable = false
            return
        }
        if (requestCode == REQ_STORAGE) {
            if (hasStorageAccess()) {
                if (pendingAutoScanEnable) {
                    pendingAutoScanEnable = false
                    getSharedPreferences(SCAN_SETTINGS, MODE_PRIVATE).edit()
                        .putBoolean(KEY_AUTO_SCAN_ENABLED, true).apply()
                }
                if (automaticScansEnabled()) scheduleAutomaticScans()
                if (pendingDownloadProtectionAfterStorage) {
                    pendingDownloadProtectionAfterStorage = false
                    requestDownloadProtectionAccessAndStart()
                } else {
                    startScan()
                }
            } else {
                pendingAutoScanEnable = false
                pendingDownloadProtectionAfterStorage = false
                status.text = "Depolama erişimi verilmedi"
                Toast.makeText(this, "Manuel ve otomatik dosya taraması için depolama erişimi gerekiyor.", Toast.LENGTH_LONG).show()
            }
            return
        }
        if (resultCode != RESULT_OK || data?.data == null) return
        val uri = data.data!!
        when (requestCode) {
            REQ_APK -> executor.execute {
                val result = inspectApk(uri)
                runOnUiThread {
                    details.text = result.report
                    if (result.threatMatch && !isFinishing && !isDestroyed) {
                        promptQuarantine(uri, result)
                    }
                }
            }
            REQ_RESTORE -> {
                val source = pendingRestoreFile
                pendingRestoreFile = null
                if (source == null || resultCode != RESULT_OK || data?.data == null) return
                val destination = data.data!!
                executor.execute {
                    val message = try {
                        contentResolver.openOutputStream(destination)?.use { output ->
                            source.inputStream().use { input -> copyBounded(input, output, MAX_APK) }
                        } ?: error("Geri yükleme hedefi açılamadı.")
                        "Karantina kopyası seçtiğin konuma geri yüklendi. Karantina kopyası ayrıca duruyor."
                    } catch (e: Exception) {
                        "Geri yükleme başarısız: ${e.message ?: e.javaClass.simpleName}"
                    }
                    runOnUiThread { if (!isFinishing && !isDestroyed) details.text = message }
                }
            }
            REQ_YARA_RULES -> {
                if (isScanning) {
                    details.text = "Tarama sürerken YARA kuralları değiştirilemez. Önce taramayı bitir."
                    return
                }
                executor.execute {
                val message = try {
                    val source = contentResolver.openInputStream(uri)!!.use { readBounded(it, 1_048_576) }
                    val count = YaraNativeEngine.importRules(applicationContext, source)
                    "YARA-X özel kuralları doğrulandı ve kaydedildi. Dosya sayısı: $count. " + YaraNativeEngine.status()
                } catch (e: Exception) {
                    "YARA kuralları eklenemedi: ${e.message ?: e.javaClass.simpleName}"
                }
                runOnUiThread { details.text = message }
                }
            }
            REQ_DOMAIN_LIST -> executor.execute {
                val message = try {
                    val source = contentResolver.openInputStream(uri)!!.use { readBounded(it, 2_097_152) }
                    "Engel listesi güncellendi: ${DomainBlocklist.replace(applicationContext, source)} alan adı."
                } catch (e: Exception) {
                    "Alan adı listesi içe aktarılamadı: ${e.message ?: e.javaClass.simpleName}"
                }
                runOnUiThread { details.text = message }
            }
            REQ_VPN -> {
                if (resultCode == RESULT_OK) startLocalDnsService()
                else details.text = "VPN izni verilmedi; DNS koruması başlatılmadı."
            }
            REQ_HASH -> executor.execute {
                val result = try {
                    val text = contentResolver.openInputStream(uri)!!.use { readBounded(it, 1_048_576) }
                    "Elle içe aktarılan liste güncellendi: ${ThreatHashStore.replace(filesDir, text)} kayıt."
                } catch (e: Exception) { "Liste içe aktarılamadı: ${e.message}" }
                runOnUiThread {
                    databaseStatusText.text = ThreatHashStore.describe(filesDir) + "\n\n" + DomainBlocklist.describe(this)
                    details.text = result
                }
            }
        }
    }

    override fun onRequestPermissionsResult(requestCode: Int, permissions: Array<out String>, grantResults: IntArray) {
        super.onRequestPermissionsResult(requestCode, permissions, grantResults)
        if (requestCode == REQ_NOTIFICATIONS) {
            val granted = grantResults.firstOrNull() == PackageManager.PERMISSION_GRANTED
            if (pendingDownloadProtectionStart) {
                pendingDownloadProtectionStart = false
                if (granted) startDownloadProtectionService()
                else details.text = "Bildirim izni verilmedi; indirme koruması için durum bildirimleri görünmeyebilir."
            }
            val pendingScan = pendingScanStart
            if (pendingScan != null) {
                pendingScanStart = null
                if (!granted) {
                    Toast.makeText(this, "Bildirim izni verilmedi. Tarama yine de sürer; ilerleme bildirimi görünmeyebilir.", Toast.LENGTH_LONG).show()
                }
                startScan(pendingScan.first, pendingScan.second, requestNotificationPermission = false)
            }
            return
        }
        if (requestCode == REQ_LEGACY_STORAGE && grantResults.firstOrNull() == PackageManager.PERMISSION_GRANTED) {
            if (pendingAutoScanEnable) {
                pendingAutoScanEnable = false
                getSharedPreferences(SCAN_SETTINGS, MODE_PRIVATE).edit()
                    .putBoolean(KEY_AUTO_SCAN_ENABLED, true).apply()
            }
            if (automaticScansEnabled()) scheduleAutomaticScans()
            if (pendingDownloadProtectionAfterStorage) {
                pendingDownloadProtectionAfterStorage = false
                requestDownloadProtectionAccessAndStart()
            } else {
                startScan()
            }
        } else if (requestCode == REQ_LEGACY_STORAGE) {
            pendingAutoScanEnable = false
            pendingDownloadProtectionAfterStorage = false
            status.text = "Depolama izni verilmedi"
        }
    }

    private fun scheduleThreatDatabaseUpdates() {
        val constraints = Constraints.Builder()
            .setRequiredNetworkType(NetworkType.CONNECTED)
            .build()
        val request = PeriodicWorkRequestBuilder<ThreatDatabaseUpdateWorker>(24, TimeUnit.HOURS)
            .setConstraints(constraints)
            .build()
        WorkManager.getInstance(this).enqueueUniquePeriodicWork(
            THREAT_DATABASE_WORK,
            ExistingPeriodicWorkPolicy.KEEP,
            request
        )
    }

    private fun refreshThreatDatabase(force: Boolean) {
        if (!force && !ThreatHashStore.shouldRefreshAndroidApkOnline(filesDir) && !ThreatHashStore.shouldRefreshOnline(filesDir) && !DomainBlocklist.shouldRefreshOnline(this)) {
            databaseStatusText.text = ThreatHashStore.describe(filesDir) + "\n\n" + DomainBlocklist.describe(this)
            return
        }
        if (isThreatUpdateRunning) {
            if (force) details.text = "Tehdit veri tabanı güncellemesi zaten sürüyor."
            return
        }
        isThreatUpdateRunning = true
        details.text = "Çevrimiçi tehdit veri tabanı kontrol ediliyor…"
        databaseExecutor.execute {
            val androidApkResult = runCatching { AndroidApkThreatFeedUpdater.update(applicationContext).message }
            val hashResult = runCatching { ThreatFeedUpdater.update(applicationContext).message }
            val domainResult = runCatching { DomainThreatFeedUpdater.update(applicationContext).message }
            val result = buildString {
                appendLine(androidApkResult.getOrElse { "Android APK tehdit kaynağı güncellenemedi: ${it.message ?: it.javaClass.simpleName}" })
                appendLine(hashResult.getOrElse { "Genel IOC kaynağı güncellenemedi: ${it.message ?: it.javaClass.simpleName}" })
                appendLine(domainResult.getOrElse { "Alan adı kaynağı güncellenemedi: ${it.message ?: it.javaClass.simpleName}" })
                if (androidApkResult.isFailure || hashResult.isFailure || domainResult.isFailure) appendLine("Hata durumunda önceki geçerli veri korunur. Genel IOC hash'leri tek başına doğrulanmış zararlı sayılmaz.")
            }
            runOnUiThread {
                isThreatUpdateRunning = false
                if (!isFinishing && !isDestroyed) {
                    databaseStatusText.text = ThreatHashStore.describe(filesDir) + "\n\n" + DomainBlocklist.describe(this)
                    details.text = result
                }
            }
        }
    }

    private fun automaticScansEnabled(): Boolean =
        getSharedPreferences(SCAN_SETTINGS, MODE_PRIVATE).getBoolean(KEY_AUTO_SCAN_ENABLED, true)

    private fun toggleAutomaticScans() {
        if (automaticScansEnabled()) {
            getSharedPreferences(SCAN_SETTINGS, MODE_PRIVATE).edit()
                .putBoolean(KEY_AUTO_SCAN_ENABLED, false).apply()
            WorkManager.getInstance(this).cancelUniqueWork(MONITOR)
            status.text = "Otomatik tarama kapalı"
            details.text = "12 saatlik planlı hızlı kontrol kapatıldı. Çeri uygulaması açılışta otomatik tarama başlatmaz; DERİN tarama manuel başlatılır."
            Toast.makeText(this, "Otomatik tarama kapatıldı.", Toast.LENGTH_SHORT).show()
            return
        }

        if (!hasStorageAccess()) {
            pendingAutoScanEnable = true
            showAccessExplanation()
            return
        }
        getSharedPreferences(SCAN_SETTINGS, MODE_PRIVATE).edit()
            .putBoolean(KEY_AUTO_SCAN_ENABLED, true).apply()
        scheduleAutomaticScans()
        status.text = "12 saatlik planlı hızlı kontrol açıldı"
        details.text = "Çeri uygulaması açıldığında tarama başlatılmaz. Android'in zamanlamasına bağlı olarak yaklaşık 12 saatte bir hızlı kontrol planlanır; tam DERİN tarama manuel başlatılır."
    }

    private fun scheduleAutomaticScans() {
        val request = PeriodicWorkRequestBuilder<FolderScanWorker>(12, TimeUnit.HOURS).build()
        WorkManager.getInstance(this).enqueueUniquePeriodicWork(MONITOR, ExistingPeriodicWorkPolicy.UPDATE, request)
    }

    private fun updateScanModeButton() {
        scanModeButton.text = if (deepScanEnabled) "DERİN MOD" else "HIZLI MOD  ·  ÖNERİLEN"
        scanModeButton.setTextColor(if (deepScanEnabled) Color.rgb(255, 207, 140) else Color.rgb(213, 238, 242))
        scanModeButton.background = rounded(
            if (deepScanEnabled) Color.rgb(62, 48, 34) else Color.rgb(28, 58, 67),
            12,
            if (deepScanEnabled) Color.rgb(131, 93, 53) else Color.rgb(49, 111, 112)
        )
    }

    private fun startSmartScan() {
        if (isScanning || isAppAuditRunning) return
        val preferences = getSharedPreferences(SCAN_SETTINGS, MODE_PRIVATE)
        if (!preferences.getBoolean(KEY_APP_AUDIT_DISCLOSURE_ACK, false)) {
            AlertDialog.Builder(this)
                .setTitle("Akıllı tarama · Gizlilik bilgisi")
                .setMessage(
                    "Akıllı tarama erişilebilir dosyaları kontrol eder ve Android'in görünür kıldığı yüklü uygulamaların izin, paket ayarı ve imza bilgilerini cihaz üzerinde inceler. " +
                        "Bu envanter Çeri tarafından sunucuya gönderilmez. Devam ettiğinde bu denetimi kabul etmiş olursun."
                )
                .setNegativeButton("İptal", null)
                .setPositiveButton("Onayla ve tara") { _, _ ->
                    preferences.edit().putBoolean(KEY_APP_AUDIT_DISCLOSURE_ACK, true).apply()
                    startScan(if (deepScanEnabled) DeviceScanMode.DEEP else DeviceScanMode.QUICK, includeAppAudit = true)
                }
                .show()
        } else {
            startScan(if (deepScanEnabled) DeviceScanMode.DEEP else DeviceScanMode.QUICK, includeAppAudit = true)
        }
    }

    private fun onBilgeModelButtonClicked() {
        val runningDownload = bilgeDownloadFuture
        if (runningDownload != null && !runningDownload.isDone) {
            BilgeModelStore.cancelDownload()
            runningDownload.cancel(true)
            bilgeDownloadFuture = null
            isBilgeBusy = false
            bilgeModelButton.isEnabled = true
            bilgeModelButton.text = "BİLGE MODELİNİ İNDİR / AÇ"
            bilgeStatusText.text = "İndirme durduruldu. Kısmi dosya sonraki denemede sürdürülebilir."
            return
        }
        if (isBilgeBusy) {
            details.text = "Bilge şu anda bir işlem yürütüyor."
            return
        }

        if (bilgeNativeHandle != 0L && bilgeTaskClassifier != null) {
            AlertDialog.Builder(this)
                .setTitle("Bilge modelini kapat")
                .setMessage("Bilge modelini bellekten kaldır. Sabit Türkçe komutlar çalışmaya devam eder.")
                .setNegativeButton("Vazgeç", null)
                .setPositiveButton("Bellekten kaldır") { _, _ -> unloadBilgeModel() }
                .show()
            return
        }

        if (!BilgeModelStore.modelExists(this)) {
            if (!BilgeModelStore.hasEnoughFreeDisk(this)) {
                bilgeStatusText.text = "Model için en az 1,2 GB boş depolama alanı gerekiyor."
                return
            }
            showBilgeModelNotice()
        } else {
            loadBilgeModel()
        }
    }

    private fun showBilgeModelNotice() {
        AlertDialog.Builder(this)
            .setTitle("Bilge modelini indir")
            .setMessage(
                "Bilge yalnızca Türkçe komutları önceden tanımlanmış Çeri görevleriyle eşleştirmek için kullanılacak. " +
                    "Sohbet etmez ve metin üretmez. Model cihazına indirilecek; komut metinleri sunucuya gönderilmez.\n\n" +
                    BilgeModelStore.SOURCE_NOTICE + "\n\n" +
                    "Bu dosya TÜBİTAK'ın resmî dağıtımı değil, topluluk tarafından hazırlanmış Q4_K_M GGUF nicemlemesidir. " +
                    "Model indirilmeden önce kaynak ve kullanım koşullarını incele. İndirme yaklaşık 830 MB veri kullanır.\n\n" +
                    "Resmî bilgilendirme: https://www.bilge.gov.tr/kullanici-bilgilendirme-ve-sorumluluk-metni/\n" +
                    "Model kaynağı: https://huggingface.co/risorc/risorc-Bilge-embedding-1B-GGUF"
            )
            .setNegativeButton("İptal", null)
            .setNeutralButton("Model sayfasını aç") { _, _ ->
                runCatching {
                    startActivity(Intent(Intent.ACTION_VIEW, Uri.parse(
                        "https://huggingface.co/risorc/risorc-Bilge-embedding-1B-GGUF"
                    )))
                }
            }
            .setPositiveButton("Koşulları inceledim · indir") { _, _ -> downloadBilgeModel() }
            .show()
    }

    private fun downloadBilgeModel() {
        if (isBilgeBusy) return
        if (!BilgeModelStore.hasEnoughFreeDisk(this)) {
            bilgeStatusText.text = "Bilge modeli için yeterli boş depolama alanı yok."
            return
        }
        isBilgeBusy = true
        bilgeModelButton.text = "İNDİRMEYİ DURDUR"
        bilgeStatusText.text = "Bilge modeli indiriliyor…"
        val future = runCatching {
            BilgeModelStore.download(
                applicationContext,
                onProgress = { downloaded, total ->
                    runOnUiThread {
                        if (!isFinishing && !isDestroyed) {
                            val progress = if (total > 0) " · %d%%".format((downloaded * 100 / total).coerceIn(0, 100)) else ""
                            bilgeStatusText.text = "Bilge indiriliyor: ${formatBytes(downloaded)} / " +
                                (if (total > 0) formatBytes(total) else "boyut bilinmiyor") + progress
                        }
                    }
                },
                onComplete = { result ->
                    runOnUiThread {
                        isBilgeBusy = false
                        bilgeDownloadFuture = null
                        if (isFinishing || isDestroyed) return@runOnUiThread
                        result.fold(
                            onSuccess = {
                                bilgeStatusText.text = "Model indirildi. Yüklemek için düğmeye yeniden bas."
                                bilgeModelButton.text = "BİLGE MODELİNİ YÜKLE"
                                details.text = "Bilge modeli Çeri'nin özel uygulama alanına kaydedildi. Henüz belleğe yüklenmedi."
                            },
                            onFailure = { error ->
                                bilgeStatusText.text = "Model indirilemedi: ${error.message ?: error.javaClass.simpleName}"
                                bilgeModelButton.text = "BİLGE MODELİNİ YENİDEN DENE"
                            }
                        )
                    }
                }
            )
        }.getOrElse { error ->
            isBilgeBusy = false
            bilgeStatusText.text = "İndirme başlatılamadı: ${error.message ?: error.javaClass.simpleName}"
            bilgeModelButton.text = "BİLGE MODELİNİ YENİDEN DENE"
            return
        }
        bilgeDownloadFuture = future
    }

    private fun loadBilgeModel() {
        if (isBilgeBusy || bilgeNativeHandle != 0L) return
        val manager = getSystemService(ACTIVITY_SERVICE) as ActivityManager
        val memory = ActivityManager.MemoryInfo()
        manager.getMemoryInfo(memory)
        val totalGb = memory.totalMem / (1024.0 * 1024.0 * 1024.0)
        val availableGb = memory.availMem / (1024.0 * 1024.0 * 1024.0)
        if (totalGb < 4.0 || availableGb < 1.8) {
            bilgeStatusText.text = "Bu anda yeterli RAM yok. Bilge kapalı kalacak; temel komutlar çalışır."
            details.text = "Bilge Q4 modeli için en az 4 GB toplam RAM ve yükleme sırasında yaklaşık 1,8 GB kullanılabilir RAM aranır. " +
                "Şu an toplam: %.1f GB · kullanılabilir: %.1f GB.".format(totalGb, availableGb)
            return
        }

        val modelPath = BilgeModelStore.modelFile(this).absolutePath
        isBilgeBusy = true
        bilgeModelButton.isEnabled = false
        bilgeModelButton.text = "BİLGE YÜKLENİYOR…"
        bilgeStatusText.text = "Bilge modeli belleğe yükleniyor…"
        taskExecutor.execute {
            var handle = 0L
            try {
                val modelFile = File(modelPath)
                check(BilgeModelStore.verifyModelIntegrity(modelFile)) {
                    BilgeModelStore.invalidateModelVerification(modelFile)
                    "Bilge model dosyasının SHA-256 doğrulaması başarısız. Model güvenlik için yüklenmedi; yeniden indir."
                }
                val threads = (Runtime.getRuntime().availableProcessors() - 1).coerceIn(1, 4)
                handle = BilgeEmbeddingNative.nativeLoadModel(modelPath, threads, 512)
                check(handle != 0L) { "Bilge modeli bu cihazda yüklenemedi." }
                runOnUiThread {
                    if (!isFinishing && !isDestroyed) {
                        bilgeStatusText.text = "Bilge modeli yüklendi · görev örnekleri hazırlanıyor…"
                    }
                }
                val classifier = BilgeTaskClassifier(applicationContext, handle) {
                    isFinishing || isDestroyed
                }
                runOnUiThread {
                    if (isFinishing || isDestroyed) {
                        BilgeEmbeddingNative.nativeReleaseModel(handle)
                        return@runOnUiThread
                    }
                    bilgeNativeHandle = handle
                    bilgeTaskClassifier = classifier
                    isBilgeBusy = false
                    bilgeModelButton.isEnabled = true
                    bilgeModelButton.text = "BİLGE MODELİNİ KAPAT"
                    bilgeStatusText.text = "Bilge etkin · Türkçe görev eşleştirme cihaz üzerinde çalışıyor."
                    details.text = "Bilge yalnızca izin verilen görevlerden birini önerebilir. Modelin önerdiği her görev başlamadan önce onay istenir."
                }
            } catch (error: Throwable) {
                if (handle != 0L) runCatching { BilgeEmbeddingNative.nativeReleaseModel(handle) }
                runOnUiThread {
                    if (!isFinishing && !isDestroyed) {
                        isBilgeBusy = false
                        bilgeModelButton.isEnabled = true
                        bilgeModelButton.text = "BİLGE MODELİNİ YENİDEN YÜKLE"
                        bilgeStatusText.text = "Bilge yüklenemedi; temel komutlar kullanılabilir."
                        details.text = "Bilge yerel modeli başlatılamadı: ${error.message ?: error.javaClass.simpleName}"
                    }
                }
            }
        }
    }

    private fun unloadBilgeModel() {
        if (isBilgeBusy) return
        val handle = bilgeNativeHandle
        if (handle == 0L) return
        isBilgeBusy = true
        bilgeModelButton.isEnabled = false
        bilgeStatusText.text = "Bilge bellekten kaldırılıyor…"
        taskExecutor.execute {
            runCatching { BilgeEmbeddingNative.nativeReleaseModel(handle) }
            runOnUiThread {
                bilgeNativeHandle = 0L
                bilgeTaskClassifier = null
                isBilgeBusy = false
                if (!isFinishing && !isDestroyed) {
                    bilgeModelButton.isEnabled = true
                    bilgeModelButton.text = "BİLGE MODELİNİ YÜKLE"
                    bilgeStatusText.text = "Bilge kapalı · temel komut yönlendirmesi etkin."
                }
            }
        }
    }

    private fun formatBytes(bytes: Long): String {
        val mb = bytes / (1024.0 * 1024.0)
        return if (mb >= 1024.0) "%.2f GB".format(mb / 1024.0) else "%.0f MB".format(mb)
    }

    private fun executeTaskCommand(rawCommand: String) {
        if (isBilgeBusy) {
            details.text = "Bilge şu anda bir görev hazırlıyor. Mevcut işlem tamamlandığında yeniden dene."
            return
        }
        val direct = CeriTaskIntentRouter.resolve(rawCommand)
        if (direct.intent != CeriTaskIntent.UNKNOWN) {
            dispatchTaskResolution(direct)
            return
        }

        val classifier = bilgeTaskClassifier
        if (classifier == null) {
            dispatchTaskResolution(CeriTaskResolution(CeriTaskIntent.UNKNOWN))
            return
        }
        if (isBilgeBusy) {
            details.text = "Bilge şu anda başka bir komutu değerlendiriyor."
            return
        }

        isBilgeBusy = true
        status.text = "Bilge komutun anlamını eşleştiriyor…"
        details.text = "Bilge yalnızca Çeri'nin izin verilen görev listesinden seçim yapabilir. Görev başlamadan önce senden onay istenecek."
        taskExecutor.execute {
            val candidate = runCatching { classifier.classify(rawCommand) }.getOrNull()
            runOnUiThread {
                isBilgeBusy = false
                if (isFinishing || isDestroyed) return@runOnUiThread

                if (candidate == null ||
                    candidate.intent == CeriTaskIntent.UNKNOWN ||
                    candidate.intent == CeriTaskIntent.UNSUPPORTED ||
                    candidate.intent == CeriTaskIntent.HELP
                ) {
                    status.text = "Bilge güvenilir bir görev eşleşmesi bulamadı"
                    details.text = "Hiçbir işlem başlatılmadı. Komutu daha açık yaz veya desteklenen görevler için 'komut yardımı' yaz."
                    return@runOnUiThread
                }

                val taskName = describeTaskIntent(candidate.intent)
                AlertDialog.Builder(this)
                    .setTitle("Bilge görev önerisi")
                    .setMessage(
                        "Komutun şu görevle eşleşti:\n\n$taskName\n\n" +
                            "Bilge yalnızca görev önerir. Çeri bu işlemi sen onayladıktan sonra başlatacak."
                    )
                    .setNegativeButton("İptal", null)
                    .setPositiveButton("Görevi çalıştır") { _, _ ->
                        dispatchTaskResolution(candidate)
                    }
                    .show()
            }
        }
    }

    private fun describeTaskIntent(intent: CeriTaskIntent): String = when (intent) {
        CeriTaskIntent.SMART_SCAN -> "Akıllı tarama"
        CeriTaskIntent.QUICK_SCAN -> "Hızlı tarama"
        CeriTaskIntent.DEEP_SCAN -> "Derin tarama"
        CeriTaskIntent.STOP_SCAN -> "Çalışan taramayı durdurma"
        CeriTaskIntent.CHECK_URL -> "Bağlantı güvenlik kontrolü"
        CeriTaskIntent.WIFI_AUDIT -> "Wi-Fi güvenlik denetimi"
        CeriTaskIntent.APP_AUDIT -> "Yüklü uygulama denetimi"
        CeriTaskIntent.MESSAGE_CHECK -> "Mesaj güvenlik kontrolü"
        CeriTaskIntent.ENABLE_DOWNLOAD_PROTECTION -> "İndirme korumasını açma"
        CeriTaskIntent.DISABLE_DOWNLOAD_PROTECTION -> "İndirme korumasını kapatma"
        CeriTaskIntent.ENABLE_DNS_PROTECTION -> "DNS korumasını açma"
        CeriTaskIntent.DISABLE_DNS_PROTECTION -> "DNS korumasını kapatma"
        CeriTaskIntent.UPDATE_THREAT_DATABASE -> "Tehdit veritabanını güncelleme"
        CeriTaskIntent.SELECT_APK -> "APK dosyası inceleme"
        CeriTaskIntent.OPEN_QUARANTINE -> "Karantina kayıtlarını açma"
        else -> "Desteklenmeyen görev"
    }

    private fun dispatchTaskResolution(resolution: CeriTaskResolution) {
        when (resolution.intent) {
            CeriTaskIntent.HELP -> {
                status.text = "Desteklenen görevler"
                details.text = """
                    - Hızlı tarama: "Hızlı tara"
                    - Derin tarama: "Telefonu baştan sona tara"
                    - Akıllı tarama: "Telefonumu güvenlik açısından kontrol et"
                    - Durdurma: "Taramayı durdur"
                    - URL: "Bu bağlantıyı kontrol et https://..."
                    - Wi-Fi: "Bağlı Wi-Fi ağını incele"
                    - Uygulamalar: "Yüklü uygulamaları denetle"
                    - Mesaj: "Bu SMS dolandırıcılık mı kontrol et"
                    - İndirme koruması: "İndirme korumasını aç/kapat"
                    - DNS koruması: "DNS korumasını aç/kapat"
                    - Tehdit listeleri: "Tehdit listelerini güncelle"
                    - APK: "APK dosyasını incele"
                    - Karantina: "Karantinadaki dosyaları göster"

                    Bilge modeli etkinse, belirsiz Türkçe komutları bu görevlerle eşleştirmeye yardımcı olur. Bilge sohbet etmez; önerdiği her görev için onay ister.
                """.trimIndent()
            }
            CeriTaskIntent.SMART_SCAN -> {
                if (isScanning || isAppAuditRunning) {
                    details.text = "Başka bir tarama veya uygulama denetimi zaten çalışıyor."
                } else {
                    status.text = "Akıllı tarama görevi seçildi"
                    startSmartScan()
                }
            }
            CeriTaskIntent.QUICK_SCAN -> {
                deepScanEnabled = false
                getSharedPreferences(SCAN_SETTINGS, MODE_PRIVATE).edit().putBoolean(KEY_DEEP_SCAN, false).apply()
                updateScanModeButton()
                if (isScanning) details.text = "Tarama zaten çalışıyor; yeni görev başlatılmadı."
                else {
                    status.text = "Hızlı tarama görevi seçildi"
                    startScan(DeviceScanMode.QUICK)
                }
            }
            CeriTaskIntent.DEEP_SCAN -> {
                deepScanEnabled = true
                getSharedPreferences(SCAN_SETTINGS, MODE_PRIVATE).edit().putBoolean(KEY_DEEP_SCAN, true).apply()
                updateScanModeButton()
                if (isScanning) details.text = "Tarama zaten çalışıyor; yeni görev başlatılmadı."
                else {
                    status.text = "Derin tarama görevi seçildi"
                    startScan(DeviceScanMode.DEEP)
                }
            }
            CeriTaskIntent.STOP_SCAN -> {
                if (isScanning || ScanForegroundService.isRunning(this)) {
                    ScanForegroundService.requestStop(this)
                    cancelButton.text = "DURDURMA İSTEĞİ GÖNDERİLDİ…"
                    cancelButton.isEnabled = false
                    status.text = "Tarama güvenli şekilde durduruluyor…"
                    details.text = "Durdurma isteği arka plan tarama servisine iletildi."
                } else {
                    details.text = "Şu anda çalışan bir tarama yok."
                }
            }
            CeriTaskIntent.CHECK_URL -> {
                status.text = "Bağlantı kontrolü seçildi"
                promptUrlCheck(resolution.extractedUrl.orEmpty())
            }
            CeriTaskIntent.WIFI_AUDIT -> {
                status.text = "Wi-Fi güvenlik incelemesi başlatıldı"
                inspectWifiSecurity()
            }
            CeriTaskIntent.APP_AUDIT -> {
                status.text = "Yüklü uygulama denetimi seçildi"
                runInstalledAppAudit()
            }
            CeriTaskIntent.MESSAGE_CHECK -> {
                status.text = "Mesaj güvenlik kontrolü seçildi"
                promptMessageCheck()
            }
            CeriTaskIntent.ENABLE_DOWNLOAD_PROTECTION -> setDownloadProtectionEnabled(true)
            CeriTaskIntent.DISABLE_DOWNLOAD_PROTECTION -> setDownloadProtectionEnabled(false)
            CeriTaskIntent.ENABLE_DNS_PROTECTION -> setLocalDnsFilterEnabled(true)
            CeriTaskIntent.DISABLE_DNS_PROTECTION -> setLocalDnsFilterEnabled(false)
            CeriTaskIntent.UPDATE_THREAT_DATABASE -> {
                status.text = "Tehdit veritabanı güncellemesi başlatıldı"
                refreshThreatDatabase(force = true)
            }
            CeriTaskIntent.SELECT_APK -> {
                status.text = "APK incelemesi için dosya seç"
                chooseApk()
            }
            CeriTaskIntent.OPEN_QUARANTINE -> {
                status.text = "Karantina kayıtları açıldı"
                showQuarantine()
            }
            CeriTaskIntent.UNSUPPORTED -> {
                status.text = "Bu görev ayrı olarak desteklenmiyor"
                details.text = "İstenen işlem güvenli biçimde eşleştirilemedi. Çeri yalnızca listelenen görevleri çalıştırır. Örneğin yalnızca İndirilenler klasörünü tarama ayrı bir tarama kapsamı olarak henüz bulunmuyor."
            }
            CeriTaskIntent.UNKNOWN -> {
                status.text = "Komut eşleşmedi"
                details.text = if (bilgeTaskClassifier == null) {
                    "Bilge modeli etkin değil; temel komut eşleştirmesi kullanılıyor. Belirsiz komutlarda işlem başlatılmadı."
                } else {
                    "Bilge bu komutu desteklenen bir görevle yeterli güven düzeyinde eşleştiremedi. Hiçbir işlem başlatılmadı."
                }
            }
        }
    }

    private fun showScanRunningUi(mode: DeviceScanMode, progressText: String, includeAppAudit: Boolean) {
        isScanning = true
        activeScanMode = mode
        scanButton.isEnabled = false
        scanModeButton.isEnabled = false
        scanButton.text = if (includeAppAudit) "AKILLI TARAMA SÜRÜYOR…" else if (mode == DeviceScanMode.DEEP) "DERİN TARAMA SÜRÜYOR…" else "HIZLI TARAMA SÜRÜYOR…"
        cancelButton.visibility = View.VISIBLE
        cancelButton.isEnabled = true
        cancelButton.text = "TARAMAYI DURDUR"
        progressBar.visibility = View.VISIBLE
        progressBar.isIndeterminate = true
        progressDetails.text = progressText.ifBlank {
            if (mode == DeviceScanMode.DEEP) "Derin tarama hazırlanıyor…" else "Hızlı tarama hazırlanıyor…"
        }
        status.text = if (includeAppAudit) "Akıllı tarama devam ediyor…" else if (mode == DeviceScanMode.DEEP) "Derin tarama devam ediyor…" else "Hızlı tarama devam ediyor…"
        protectionStatusLabel.text = "TARAMA DEVAM EDİYOR"
        protectionStatusSub.text = if (includeAppAudit) "Dosyalar ve görünür uygulamalar arka planda denetleniyor." else "Depolama dosyaları arka planda denetleniyor."
    }

    private fun restoreScanSession() {
        val state = ScanForegroundService.readUiState(this)
        if (state.running) {
            showScanRunningUi(state.mode, state.progressText, state.includeAppAudit)
            return
        }
        isScanning = false
        if (state.interrupted) {
            scanButton.isEnabled = true
            scanModeButton.isEnabled = true
            cancelButton.visibility = View.GONE
            progressBar.isIndeterminate = false
            progressBar.progress = 0
            status.text = "Önceki tarama kesintiye uğradı"
            progressDetails.text = "Android süreci sonlandırmış olabilir. Tamamlanmayan içerikler temiz kabul edilmedi."
            protectionStatusLabel.text = "TARAMA TAMAMLANMADI"
            protectionStatusSub.text = "Güvenli sonuç için yeni tarama başlat."
            details.text = "Önceki arka plan taraması beklenmedik biçimde kesildi. Rapor temiz sonucu olarak değerlendirilmemelidir; yeni tarama başlatabilirsin."
        }
        ScanForegroundService.consumeCompletedResult(this)?.let(::applyCompletedScan)
    }

    private fun applyCompletedScan(result: CompletedScanResult) {
        isScanning = false
        scanButton.isEnabled = true
        scanModeButton.isEnabled = true
        scanButton.text = "YENİDEN AKILLI TARA  →"
        cancelButton.visibility = View.GONE
        cancelButton.isEnabled = true
        progressBar.isIndeterminate = false
        val partial = result.partial || result.cancelled || result.failed
        status.text = when {
            result.failed -> "Tarama tamamlanamadı"
            result.cancelled -> "Tarama durduruldu"
            partial && result.includeAppAudit -> "Akıllı tarama kısmi tamamlandı"
            partial -> "Tarama kısmi tamamlandı"
            result.includeAppAudit -> "Akıllı tarama tamamlandı"
            else -> "Depolama taraması tamamlandı"
        }
        progressBar.progress = if (partial) 0 else 100
        progressDetails.text = when {
            result.failed -> "Tarama hatası oluştu; kapsam doğrulanamadı."
            result.cancelled -> "Kullanıcı isteğiyle durduruldu. Tamamlanmayan içerikler temiz kabul edilmedi."
            partial -> "Bazı klasörler veya analizler tamamlanamadı. Ayrıntılar raporda; eksikler temiz kabul edilmedi."
            result.mode == DeviceScanMode.QUICK -> "Hızlı tarama tamamlandı. Atlanan içerik bilgileri raporda."
            else -> "Derin tarama tamamlandı; Android'in erişime açtığı kapsam kontrol edildi."
        }
        totalValue.text = (result.bytesRead / (1024L * 1024L)).toString() + " MB"
        filesValue.text = result.filesSeen.toString()
        matchValue.text = result.matches.toString()
        details.text = result.report
        val completedAt = System.currentTimeMillis()
        if (!partial) {
            getSharedPreferences(SCAN_SETTINGS, MODE_PRIVATE).edit()
                .putLong(KEY_LAST_SCAN_AT, completedAt).apply()
        }
        protectionStatusLabel.text = when {
            result.confirmedThreats.isNotEmpty() -> "DOĞRULANMIŞ TEHDİT BULUNDU"
            partial -> "KISMİ TARAMA TAMAMLANDI"
            else -> "SON TARAMA TAMAMLANDI"
        }
        protectionStatusSub.text = if (partial) {
            "Kısmi tarama · Son başarılı tarama kaydı korunuyor · Doğrulanmış tehdit: " +
                result.confirmedThreats.size
        } else {
            "Son kontrol: " + formatLastScan(completedAt) +
                " · Doğrulanmış tehdit: " + result.confirmedThreats.size
        }
        if (result.confirmedThreats.isNotEmpty() && !isFinishing && !isDestroyed) {
            promptConfirmedThreatActions(result.confirmedThreats)
        }
    }

    private fun startScan(
        mode: DeviceScanMode = if (deepScanEnabled) DeviceScanMode.DEEP else DeviceScanMode.QUICK,
        includeAppAudit: Boolean = false,
        requestNotificationPermission: Boolean = true
    ) {
        if (isScanning || ScanForegroundService.isRunning(this)) return
        if (!hasStorageAccess()) { showAccessExplanation(); return }
        if (requestNotificationPermission && Build.VERSION.SDK_INT >= 33 &&
            checkSelfPermission(Manifest.permission.POST_NOTIFICATIONS) != PackageManager.PERMISSION_GRANTED
        ) {
            pendingScanStart = mode to includeAppAudit
            requestPermissions(arrayOf(Manifest.permission.POST_NOTIFICATIONS), REQ_NOTIFICATIONS)
            return
        }
        cancelRequested = false
        showScanRunningUi(
            mode,
            if (mode == DeviceScanMode.DEEP) "Derin tarama servisi başlatılıyor…" else "Hızlı tarama servisi başlatılıyor…",
            includeAppAudit
        )
        details.text = if (mode == DeviceScanMode.DEEP) {
            "Erişilebilir tüm dosyaların içeriği SHA-256 ile okunacak. Çeri başka bir uygulamaya geçsen de arka planda taramaya devam eder."
        } else {
            "Hızlı tarama arka plan servisinde çalışır. Atlanan dosyalar temiz kabul edilmez."
        }
        try {
            ScanForegroundService.start(this, mode, includeAppAudit)
        } catch (error: Exception) {
            isScanning = false
            scanButton.isEnabled = true
            scanModeButton.isEnabled = true
            cancelButton.visibility = View.GONE
            progressBar.isIndeterminate = false
            status.text = "Arka plan taraması başlatılamadı"
            progressDetails.text = error.message ?: error.javaClass.simpleName
            details.text = "Android ön plan tarama servisini başlatmaya izin vermedi. Çeri açıkken yeniden dene; tarama başlatılmadı."
            protectionStatusLabel.text = "TARAMA BAŞLATILAMADI"
            protectionStatusSub.text = "Hiçbir dosya taranmadı."
        }
    }

    /**
     * Only exact hash matches from the user-managed list or validated Android APK feed
     * reach this flow. YARA review matches and permission heuristics never trigger quarantine.
     */
    private fun promptConfirmedThreatActions(threats: List<ConfirmedThreatFile>) {
        val unique = threats.distinctBy { Triple(it.absolutePath, it.matchedSha256, it.matchedEntryName) }
        if (unique.isEmpty() || isFinishing || isDestroyed) return
        val lines = unique.take(12).joinToString("\n") { threat ->
            "• ${threat.fileName}${threat.matchedEntryName?.let { "!/$it" } ?: ""}\n  SHA-256: ${threat.matchedSha256}"
        }
        AlertDialog.Builder(this)
            .setTitle("Doğrulanmış tehdit bulundu")
            .setMessage(
                "Aşağıdaki içerikler doğrulanmış tehdit SHA-256 listesiyle birebir eşleşti. " +
                    "Çeri temiz dosyaları, sıradan izinleri veya yalnızca YARA inceleme sinyallerini bu listeye eklemez.\n\n" +
                    lines + (if (unique.size > 12) "\n… ve ${unique.size - 12} tehdit daha" else "") +
                    "\n\nÖnce özel karantinaya doğrulanmış kopya alınacak. Orijinalleri silmek/kaldırmak için ayrıca onay isteyeceğim."
            )
            .setNegativeButton("Şimdilik bırak", null)
            .setPositiveButton("Karantinaya al") { _, _ ->
                details.text = "Doğrulanmış tehditler güvenli karantinaya kopyalanıyor…"
                executor.execute {
                    val copies = mutableListOf<QuarantineCopy>()
                    val packageCandidates = unique.mapNotNull { it.installedPackageName }.distinct()
                    val failures = mutableListOf<String>()
                    unique.distinctBy { it.absolutePath to it.sha256 }.forEach { threat ->
                        try {
                            val source = File(threat.absolutePath)
                            require(source.isFile && source.canRead()) { "Kaynak dosya okunamıyor: ${threat.fileName}" }
                            require(sha256File(source) == threat.sha256) {
                                "Kaynak dosya taramadan sonra değişti: ${threat.fileName}"
                            }
                            val directory = File(filesDir, "quarantine")
                            if (!directory.exists() && !directory.mkdirs()) {
                                error("Özel karantina klasörü oluşturulamadı.")
                            }
                            val safeName = threat.fileName.replace(Regex("[^A-Za-z0-9._-]"), "_").take(100)
                            val stem = "threat-${threat.matchedSha256.take(12)}-$safeName"
                            var target = File(directory, stem)
                            if (target.exists()) {
                                target = File(directory, "${System.currentTimeMillis()}-$stem")
                            }
                            require(source.length() <= directory.usableSpace - 32L * 1024L * 1024L) {
                                "Karantina için yeterli boş alan yok: ${threat.fileName}"
                            }
                            val temp = File(directory, target.name + ".tmp")
                            try {
                                source.inputStream().use { input ->
                                    FileOutputStream(temp).use { output -> input.copyTo(output, 64 * 1024) }
                                }
                                require(sha256File(temp) == threat.sha256) {
                                    "Karantina kopyasının SHA-256 doğrulaması başarısız: ${threat.fileName}"
                                }
                                require(temp.renameTo(target)) { "Karantina dosyası kaydedilemedi: ${threat.fileName}" }
                            } finally {
                                temp.delete()
                            }
                            copies += QuarantineCopy(threat, target)
                        } catch (error: Exception) {
                            failures += "${threat.fileName}: ${error.message ?: error.javaClass.simpleName}"
                        }
                    }
                    runOnUiThread {
                        if (isFinishing || isDestroyed) return@runOnUiThread
                        val packages = packageCandidates.filter { packageName -> copies.any { it.threat.installedPackageName == packageName } }
                        val report = buildString {
                            appendLine("Karantinaya alınan doğrulanmış kopya: ${copies.size}")
                            appendLine("Karantina kopyası doğrulanan kullanıcı uygulaması: ${packages.size}")
                            failures.forEach { appendLine("Karantina başarısız: $it") }
                        }
                        details.text = report
                        promptOriginalThreatRemoval(copies, packages)
                    }
                }
            }
            .show()
    }

    private fun promptOriginalThreatRemoval(copies: List<QuarantineCopy>, packageNames: List<String>) {
        if (copies.isEmpty() && packageNames.isEmpty()) return
        val removableFiles = copies.filter { it.threat.installedPackageName == null }
        val installedApks = copies.filter { it.threat.installedPackageName != null }
        val fileText = removableFiles.joinToString("\n") { it.threat.fileName }
        val packageText = (packageNames + installedApks.mapNotNull { it.threat.installedPackageName }).distinct().joinToString("\n")
        AlertDialog.Builder(this)
            .setTitle("Orijinalleri kaldırmak istiyor musun?")
            .setMessage(
                (if (removableFiles.isNotEmpty()) "Karantina kopyası doğrulanan dosyalar:\n$fileText\n\n" else "") +
                    (if (packageNames.isNotEmpty()) "Android kaldırma ekranı açılacak paketler:\n$packageText\n\n" else "") +
                    "Bu ikinci onayı vermeden hiçbir orijinal dosya silinmez ve hiçbir uygulama kaldırılmaz."
            )
            .setNegativeButton("Karantinada bırak", null)
            .setPositiveButton("Onayla ve kaldır") { _, _ ->
                details.text = "Orijinal dosyalar tekrar hash doğrulamasından geçiriliyor…"
                executor.execute {
                    val removed = mutableListOf<String>()
                    val retained = mutableListOf<String>()
                    removableFiles.forEach { copy ->
                        val source = File(copy.threat.absolutePath)
                        val deleted = runCatching {
                            source.isFile && sha256File(source) == copy.threat.sha256 && source.delete()
                        }.getOrDefault(false)
                        if (deleted) removed += copy.threat.fileName else retained += copy.threat.fileName
                    }
                    runOnUiThread {
                        if (isFinishing || isDestroyed) return@runOnUiThread
                        details.text = buildString {
                            appendLine("Silinen orijinal dosya: ${removed.size}")
                            appendLine("Android izni/sağlayıcısı nedeniyle silinemeyen: ${retained.size}")
                            retained.forEach { appendLine("Orijinal yerinde kaldı: $it") }
                        }
                        val confirmedPackages = (packageNames + installedApks.mapNotNull { it.threat.installedPackageName }).distinct()
                        if (confirmedPackages.isNotEmpty()) promptPackageUninstall(confirmedPackages)
                    }
                }
            }
            .show()
    }

    private fun promptPackageUninstall(packageNames: List<String>) {
        val removable = packageNames.distinct().filter { packageName ->
            runCatching {
                val info = packageManager.getApplicationInfo(packageName, 0)
                val systemMask = android.content.pm.ApplicationInfo.FLAG_SYSTEM or
                    android.content.pm.ApplicationInfo.FLAG_UPDATED_SYSTEM_APP
                info.flags and systemMask == 0
            }.getOrDefault(false)
        }
        val protected = packageNames.distinct() - removable.toSet()
        val message = buildString {
            if (removable.isNotEmpty()) appendLine("Kaldırma onayı için bir uygulama seç:")
            if (protected.isNotEmpty()) appendLine("Sistem uygulaması veya artık kurulu olmayan paket; Çeri normal uygulama yetkisiyle kaldıramaz: ${protected.joinToString()}")
        }
        if (removable.isEmpty()) {
            AlertDialog.Builder(this).setTitle("Uygulama işlemi")
                .setMessage(message.ifBlank { "Kaldırılacak kullanıcı uygulaması bulunamadı." })
                .setPositiveButton("Tamam", null).show()
            return
        }
        AlertDialog.Builder(this)
            .setTitle("Android uygulama kaldırma")
            .setMessage(message)
            .setItems(removable.toTypedArray()) { _, index ->
                val packageName = removable[index]
                runCatching {
                    startActivity(Intent(Intent.ACTION_DELETE, Uri.parse("package:$packageName")))
                }.onFailure {
                    details.text = "Android kaldırma ekranı açılamadı: $packageName"
                }
            }
            .setNegativeButton("Daha sonra", null)
            .show()
    }

    private fun updateProgress(p: DeviceScanProgress) {
        if (!isScanning) return
        when (p.stage) {
            DeviceScanStage.COUNTING -> {
                progressBar.isIndeterminate = false
                status.text = if (activeScanMode == DeviceScanMode.DEEP) "Derin tarama hazırlanıyor…" else "Hızlı tarama hazırlanıyor…"
                progressDetails.text = "Öncelikli klasörler sıralanıyor."
            }
            DeviceScanStage.SCANNING -> {
                progressBar.isIndeterminate = true
                val mbRead = p.bytesDone / (1024L * 1024L)
                val mbFound = p.totalBytes / (1024L * 1024L)
                val yaraMb = p.yaraBytesProcessed / (1024L * 1024L)
                val speed = p.bytesPerSecond / (1024L * 1024L)
                status.text = if (activeScanMode == DeviceScanMode.DEEP) {
                    "Derin tarama · Uygulama envanteri ${p.appsDone}/${p.appsTotal} · Depolama ${p.filesDone}"
                } else {
                    "Hızlı tarama · Uygulama envanteri ${p.appsDone}/${p.appsTotal} · Depolama ${p.filesDone}"
                }
                progressDetails.text =
                    "Kurulu APK: ${p.apkPathsProcessed}/${p.apkPathsDiscovered} kaynak/split işleme alındı · SHA-256: ${p.apkPathsSha256Verified}\n" +
                    "Depolama: ${p.filesDone} dosya dolaşıldı · SHA-256: ${p.filesSha256Verified} · ${mbRead} MB okundu · ${p.filesPerSecond} dosya/sn\n" +
                    "YARA-X: ${p.yaraFilesScanned} yeni tarama · ${p.yaraCacheHits} önbellek · ${p.yaraFilesInProgress} aktif · ${p.yaraArchiveEntriesScanned} arşiv girdisi · ${yaraMb} MB içerik verisi işlenen\n" +
                    "CPU: ${p.cpuPercentTotal}% toplam (${p.cpuPercentOneCore}% tek çekirdek) · RAM PSS: ${p.memoryPssMb} MB (%${p.memoryPercentRam} RAM) · ${speed} MB/sn · ${p.workerCount} işçi · ${p.hashBufferMb} MB/işçi · RAM tavanı %${p.memoryBudgetPercent}\n" +
                    "Keşfedilen: ${mbFound} MB · ${formatDuration(p.elapsedMillis)}"
            }
        }
    }

    private fun formatDuration(millis: Long): String {
        val seconds = (millis / 1000L).coerceAtLeast(0L)
        val hours = seconds / 3600L
        val minutes = (seconds % 3600L) / 60L
        val secs = seconds % 60L
        return if (hours > 0L) "${hours} sa ${minutes} dk" else if (minutes > 0L) "${minutes} dk ${secs} sn" else "${secs} sn"
    }

    private fun runInstalledAppAudit() {
        if (isAppAuditRunning) {
            Toast.makeText(this, "Uygulama denetimi zaten sürüyor.", Toast.LENGTH_SHORT).show()
            return
        }
        val preferences = getSharedPreferences(SCAN_SETTINGS, MODE_PRIVATE)
        if (!preferences.getBoolean(KEY_APP_AUDIT_DISCLOSURE_ACK, false)) {
            AlertDialog.Builder(this)
                .setTitle("Uygulama envanteri gizliliği")
                .setMessage(
                    "Çeri, güvenlik denetimi için telefondaki görünür yüklü uygulamaların adını, izin beyanlarını, paket ayarlarını ve imza sertifikası parmak izlerini okur. " +
                        "Bu bilgiler yalnızca cihazda değerlendirilir; uygulama listesi veya dosyaların sunucuya gönderilmez. " +
                        "Android'in gizlediği paketler ve diğer uygulamaların özel verileri okunamaz."
                )
                .setNegativeButton("Vazgeç", null)
                .setPositiveButton("Onayla ve denetle") { _, _ ->
                    preferences.edit().putBoolean(KEY_APP_AUDIT_DISCLOSURE_ACK, true).apply()
                    startInstalledAppAudit()
                }
                .show()
            return
        }
        startInstalledAppAudit()
    }

    private fun startInstalledAppAudit() {
        if (isAppAuditRunning) return
        isAppAuditRunning = true
        status.text = "Yüklü uygulamalar güvenlik açısından inceleniyor…"
        details.text = "İzinler, erişilebilirlik servisleri, dışa açık bileşenler ve imza sertifikaları kontrol ediliyor."
        auditExecutor.execute {
            val report = try {
                InstalledAppAuditor.audit(applicationContext).toReport()
            } catch (e: Exception) {
                "Uygulama güvenlik denetimi tamamlanamadı: ${e.message ?: e.javaClass.simpleName}"
            }
            runOnUiThread {
                isAppAuditRunning = false
                if (!isFinishing && !isDestroyed) {
                    status.text = "Uygulama güvenlik denetimi tamamlandı"
                    details.text = report
                }
            }
        }
    }

    private fun runYaraSelfTest() {
        if (isScanning) {
            details.text = "YARA-X testi için taramanın bitmesini bekle."
            return
        }
        details.text = "YARA-X zararsız imza testi çalıştırılıyor…"
        auditExecutor.execute {
            val message = YaraNativeEngine.selfTest(applicationContext)
            runOnUiThread { if (!isFinishing && !isDestroyed) details.text = message }
        }
    }

    private fun chooseYaraRules() = chooseTextDocument(REQ_YARA_RULES)
    private fun chooseDomainList() = chooseTextDocument(REQ_DOMAIN_LIST)

    private fun chooseTextDocument(requestCode: Int) {
        val intent = Intent(Intent.ACTION_OPEN_DOCUMENT).apply {
            addCategory(Intent.CATEGORY_OPENABLE)
            type = "text/plain"
        }
        startActivityForResult(intent, requestCode)
    }

    private fun promptWebRiskKey() {
        val input = EditText(this).apply {
            inputType = InputType.TYPE_CLASS_TEXT or InputType.TYPE_TEXT_VARIATION_PASSWORD
            hint = "Google Web Risk API anahtarı"
            setText(WebRiskKeyVault.read(this@MainActivity).orEmpty())
        }
        AlertDialog.Builder(this)
            .setTitle("Web Risk API anahtarı")
            .setMessage("Google Cloud projesinde Web Risk API etkin olmalı. Anahtar cihazda Android Keystore AES-GCM ile şifreli saklanır. Bu servis Google Cloud hesabı ve faturalandırma ayarı gerektirebilir.")
            .setView(input)
            .setNegativeButton("İptal", null)
            .setNeutralButton("Anahtarı sil") { _, _ ->
                WebRiskKeyVault.clear(this)
                details.text = "Web Risk API anahtarı silindi."
            }
            .setPositiveButton("Kaydet") { _, _ ->
                try {
                    WebRiskKeyVault.save(this, input.text.toString())
                    details.text = "Web Risk API anahtarı şifreli kaydedildi."
                } catch (e: Exception) {
                    details.text = "Anahtar kaydedilemedi: ${e.message}"
                }
            }
            .show()
    }

    private fun promptUrlCheck(initial: String = "") {
        val input = EditText(this).apply {
            inputType = InputType.TYPE_CLASS_TEXT or InputType.TYPE_TEXT_VARIATION_URI
            hint = "https://example.com"
            setText(initial)
        }
        AlertDialog.Builder(this)
            .setTitle("Bağlantı güvenlik kontrolü")
            .setMessage("URL önce cihazda yerel biçim kontrollerinden geçer. Web Risk anahtarı varsa tam URL Google'a gönderilmeden önce ayrıca onayın istenir.")
            .setView(input)
            .setNegativeButton("İptal", null)
            .setPositiveButton("Kontrol et") { _, _ ->
                val raw = input.text.toString()
                if (WebRiskKeyVault.read(this).isNullOrBlank()) {
                    showLocalUrlReport(raw)
                } else {
                    AlertDialog.Builder(this)
                        .setTitle("URL Google'a gönderilsin mi?")
                        .setMessage("Tam adres tehdit listesi sorgusu için Google Web Risk'e HTTPS üzerinden gönderilecek. Çeri URL geçmişi saklamaz.")
                        .setNegativeButton("Yalnızca yerel") { _, _ -> showLocalUrlReport(raw) }
                        .setPositiveButton("Google Web Risk") { _, _ -> performWebRiskLookup(raw) }
                        .show()
                }
            }
            .show()
    }

    private fun showLocalUrlReport(raw: String) {
        details.text = try {
            val url = UrlSafety.canonicalize(raw)
            val warnings = UrlSafety.warnings(url).toMutableList()
            val host = java.net.URI(url).host
            if (host != null && DomainBlocklist.isBlocked(applicationContext, host)) {
                warnings += "Alan adı Çeri'nin yerel tehdit listesinde bulunuyor"
            }
            buildString {
                appendLine("ÇERİ · YEREL URL KONTROLÜ")
                appendLine("Adres: $url")
                if (warnings.isEmpty()) appendLine("Belirgin yerel şüphe sinyali bulunmadı. Bu, adresin güvenli olduğunu kanıtlamaz.")
                else warnings.forEach { appendLine("UYARI: $it") }
                appendLine("Bilinen zararlı bağlantı listesi kontrolü için Web Risk API anahtarı gerekir.")
            }
        } catch (e: Exception) {
            "URL kontrol edilemedi: ${e.message ?: e.javaClass.simpleName}"
        }
    }

    private fun performWebRiskLookup(raw: String) {
        details.text = "Google Web Risk sorgusu yapılıyor…"
        databaseExecutor.execute {
            val result = WebRiskLookup.check(applicationContext, raw)
            runOnUiThread {
                if (isFinishing || isDestroyed) return@runOnUiThread
                details.text = result.report()
                if (result.isThreat) {
                    AlertDialog.Builder(this)
                        .setTitle("Tehdit listesinde eşleşme")
                        .setMessage("Bu adresin alan adını yerel DNS engel listesine eklemek ister misin?")
                        .setNegativeButton("Hayır", null)
                        .setPositiveButton("Engel listesine ekle") { _, _ ->
                            val host = runCatching { java.net.URI(result.url).host }.getOrNull()
                            val added = host?.let { DomainBlocklist.add(applicationContext, it) } ?: false
                            details.append("\n\n" + if (added) "Alan adı DNS engel listesine eklendi." else "Alan adı zaten listede veya eklenemedi.")
                        }
                        .show()
                }
            }
        }
    }

    private fun handleSharedUrl(source: Intent?) {
        if (source?.action != Intent.ACTION_SEND) return
        val text = source.getStringExtra(Intent.EXTRA_TEXT).orEmpty().trim()
        if (text.isBlank()) return
        val assessment = SmsFraudAnalyzer.assess(text)
        details.text = if (assessment.suspicious) {
            "ŞÜPHELİ MESAJ İŞARETLERİ\n" + assessment.reasons.joinToString("\n") { "• $it" } +
                "\n\nBu otomatik değerlendirme kesin hüküm değildir."
        } else {
            "Belirgin dolandırıcılık işareti bulunmadı. Bu sonuç mesajın güvenli olduğunu garanti etmez."
        }
        val found = Regex("""(?i)https?://[^\s<>()]+|www\.[^\s<>()]+""").find(text) ?: return
        promptUrlCheck(found.value.trimEnd('.', ',', ')', ']', '}', '!'))
    }

    override fun onNewIntent(intent: Intent?) {
        super.onNewIntent(intent)
        setIntent(intent)
        handleSharedUrl(intent)
    }

    private fun inspectWifiSecurity() {
        auditExecutor.execute {
            val report = runCatching { WifiSecurityAudit.inspect(applicationContext).toReport() }
                .getOrElse { "Wi-Fi kontrolü tamamlanamadı: ${it.message ?: it.javaClass.simpleName}" }
            runOnUiThread { if (!isFinishing && !isDestroyed) details.text = report }
        }
    }

    private fun messageProtectionStatus(): String = "MANUEL KONTROL"

    private fun promptMessageCheck() {
        val input = EditText(this).apply {
            inputType = InputType.TYPE_CLASS_TEXT or InputType.TYPE_TEXT_FLAG_MULTI_LINE
            minLines = 4
            maxLines = 8
            hint = "Şüpheli mesajın metnini buraya yapıştır"
            setPadding(dp(12), dp(10), dp(12), dp(10))
        }
        AlertDialog.Builder(this)
            .setTitle("Şüpheli mesaj kontrolü")
            .setMessage("Yalnızca buraya yapıştırdığın veya paylaşarak gönderdiğin metin cihaz üzerinde incelenir. Bildirimlerini ve SMS kutunu okumaz.")
            .setView(input)
            .setNegativeButton("İptal", null)
            .setPositiveButton("Metni incele") { _, _ ->
                val text = input.text?.toString().orEmpty().trim()
                if (text.isBlank()) {
                    details.text = "İncelenecek mesaj metni girilmedi."
                } else {
                    val assessment = SmsFraudAnalyzer.assess(text)
                    details.text = if (assessment.suspicious) {
                        "ŞÜPHELİ MESAJ İŞARETLERİ\n" + assessment.reasons.joinToString("\n") { "• $it" } +
                            "\n\nBu otomatik değerlendirme kesin hüküm değildir. Bağlantılara tıklama ve hassas bilgilerini paylaşma."
                    } else {
                        "Belirgin dolandırıcılık işareti bulunmadı. Bu sonuç mesajın güvenli olduğunu garanti etmez."
                    }
                }
            }
            .show()
    }

    private fun toggleDownloadProtection() {
        setDownloadProtectionEnabled(!DownloadProtectionService.isRunning(this))
    }

    private fun setDownloadProtectionEnabled(enabled: Boolean) {
        val running = DownloadProtectionService.isRunning(this)
        if (!enabled) {
            if (!running) {
                details.text = "İndirme koruması zaten kapalı."
                return
            }
            startService(Intent(this, DownloadProtectionService::class.java).setAction(DownloadProtectionService.ACTION_STOP))
            details.text = "Çeri ortak dosya izlemeyi durduruyor."
            if (::downloadStatusBadge.isInitialized) downloadStatusBadge.text = "DURDURULUYOR"
            window.decorView.postDelayed({ refreshProtectionBadges() }, 900L)
            return
        }
        if (running) {
            details.text = "İndirme koruması zaten etkin."
            return
        }
        showDownloadProtectionDisclosure()
    }

    private fun showDownloadProtectionDisclosure() {
        AlertDialog.Builder(this)
            .setTitle("Dosya izleme · Gizlilik bilgisi")
            .setMessage(
                "Bu özelliği açtığında Çeri, erişebildiği ortak depolamadaki İndirilenler, Belgeler, Resimler ve DCIM klasörlerini ve sınırlı derinlikteki alt klasörlerini izler. " +
                    "Yeni veya değişen desteklenen APK/arşiv adayları cihaz üzerinde SHA-256 ve yerel YARA-X kurallarıyla incelenir; dosya içeriği ve dosya listesi bu izleme özelliği tarafından sunucuya yüklenmez. " +
                    "Uygun bulgular için bildirim gösterilir. Çeri diğer uygulamaların dosya işlemlerini durduramaz veya geri alamaz; Android'in erişim vermediği klasörler kapsam dışıdır. " +
                    "Özelliği Çeri'deki Dosya izleme kutusundan istediğin zaman kapatabilirsin."
            )
            .setNegativeButton("Vazgeç") { _, _ ->
                details.text = "Dosya izleme açılmadı."
            }
            .setPositiveButton("Onayla ve devam et") { _, _ ->
                requestDownloadProtectionAccessAndStart()
            }
            .show()
    }

    private fun requestDownloadProtectionAccessAndStart() {
        if (!hasStorageAccess()) {
            pendingDownloadProtectionAfterStorage = true
            showAccessExplanation()
            return
        }
        if (Build.VERSION.SDK_INT >= 33 &&
            checkSelfPermission(Manifest.permission.POST_NOTIFICATIONS) != PackageManager.PERMISSION_GRANTED
        ) {
            pendingDownloadProtectionStart = true
            requestPermissions(arrayOf(Manifest.permission.POST_NOTIFICATIONS), REQ_NOTIFICATIONS)
            details.text = "İndirme uyarılarının görünebilmesi için bildirim izni gerekiyor."
            return
        }
        startDownloadProtectionService()
    }

    private fun startDownloadProtectionService() {
        val intent = Intent(this, DownloadProtectionService::class.java).setAction(DownloadProtectionService.ACTION_START)
        if (Build.VERSION.SDK_INT >= 26) startForegroundService(intent) else startService(intent)
        details.text = "Çeri ortak dosya izlemeyi başlatıyor. Kapsam: erişilebilir Download, Documents, Pictures ve DCIM klasörleri. Yeni APK/arşivler incelenir; kısa sürede çok sayıda dosya değişimi için uyarı verilir. Dosya işlemlerini sistem genelinde durduramaz veya geri alamaz."
        if (::downloadStatusBadge.isInitialized) downloadStatusBadge.text = "BAŞLATILIYOR"
        window.decorView.postDelayed({ refreshProtectionBadges() }, 900L)
    }

    private fun toggleLocalDnsFilter() {
        setLocalDnsFilterEnabled(!LocalDnsFilterVpnService.isRunning(this))
    }

    private fun setLocalDnsFilterEnabled(enabled: Boolean) {
        val running = LocalDnsFilterVpnService.isRunning(this)
        if (!enabled) {
            if (!running) {
                details.text = "DNS koruması zaten kapalı."
                return
            }
            startService(Intent(this, LocalDnsFilterVpnService::class.java).setAction(LocalDnsFilterVpnService.ACTION_STOP))
            details.text = "Çeri DNS koruması durduruluyor."
            if (::dnsStatusBadge.isInitialized) dnsStatusBadge.text = "DURDURULUYOR"
            window.decorView.postDelayed({ refreshProtectionBadges() }, 900L)
            return
        }
        if (running) {
            details.text = "DNS koruması zaten etkin."
            return
        }
        if (DomainBlocklist.count(this) == 0) {
            AlertDialog.Builder(this)
                .setTitle("DNS engel listesi boş")
                .setMessage("Önce güvenilir bir hosts/domain listesi içe aktar. Boş listeyle koruma başlamaz.")
                .setPositiveButton("Listeyi içe aktar") { _, _ -> chooseDomainList() }
                .setNegativeButton("İptal", null)
                .show()
            return
        }
        AlertDialog.Builder(this)
            .setTitle("DNS koruması · Ağ gizliliği")
            .setMessage(
                "Çeri yalnızca sanal DNS adresine yönlendirilen IPv4 UDP DNS sorgularını işler; tüm uygulama trafiğini, web sayfası içeriğini veya diğer bağlantıları VPN üzerinden geçirmez. " +
                    "Sorgulanan alan adı önce cihazındaki içe aktarılmış engel listesiyle karşılaştırılır. Engellenmeyen DNS sorguları çözümleme için Cloudflare'ın 1.1.1.1 hizmetine, " +
                    "one.one.one.one sunucu adı doğrulanarak DNS-over-TLS üzerinden şifreli biçimde iletilir. DNS sağlayıcısı Cloudflare sorgulanan alan adlarını ve bağlantının kaynak IP adresini görebilir. " +
                    "Bu özellik IPv6 DNS sorgularını ve uygulamaların kendi şifreli DNS-over-HTTPS bağlantılarını filtrelemez. Dosyalar, mesajlar ve normal uygulama içeriği bu DNS filtresi üzerinden gönderilmez. " +
                    "Etkin olduğunda kalıcı bir koruma bildirimi görünür; DNS korumasını Çeri'den kapatabilirsin. Kabul edersen Android ayrıca kendi VPN izin ekranını gösterecektir."
            )
            .setNegativeButton("İptal") { _, _ ->
                details.text = "DNS koruması açılmadı."
            }
            .setPositiveButton("Kabul et ve devam et") { _, _ ->
                requestLocalDnsVpnPermission()
            }
            .show()
    }

    private fun requestLocalDnsVpnPermission() {
        val prepare = VpnService.prepare(this)
        if (prepare != null) startActivityForResult(prepare, REQ_VPN) else startLocalDnsService()
    }

    private fun startLocalDnsService() {
        val serviceIntent = Intent(this, LocalDnsFilterVpnService::class.java).setAction(LocalDnsFilterVpnService.ACTION_START)
        if (Build.VERSION.SDK_INT >= 26) startForegroundService(serviceIntent) else startService(serviceIntent)
        details.text = "Çeri yerel DNS koruması başlatılıyor. DNS sorguları Cloudflare DNS-over-TLS'ye iletilir; içe aktardığın listede olan alan adları engellenir. Bu genel amaçlı VPN değildir."
        if (::dnsStatusBadge.isInitialized) dnsStatusBadge.text = "BAŞLATILIYOR"
        window.decorView.postDelayed({ refreshProtectionBadges() }, 900L)
    }

    private fun chooseApk() {
        val i = Intent(Intent.ACTION_OPEN_DOCUMENT).apply {
            addCategory(Intent.CATEGORY_OPENABLE)
            type = "application/vnd.android.package-archive"
        }
        startActivityForResult(i, REQ_APK)
    }

    private fun chooseHashList() {
        val i = Intent(Intent.ACTION_OPEN_DOCUMENT).apply { addCategory(Intent.CATEGORY_OPENABLE); type = "text/plain" }
        startActivityForResult(i, REQ_HASH)
    }

    private fun inspectApk(uri: Uri): ApkInspectionResult {
        val lowResourceMode = ScanTuning.isLowResourceDevice(applicationContext)
        if (lowResourceMode) {
            runCatching {
                android.os.Process.setThreadPriority(android.os.Process.THREAD_PRIORITY_BACKGROUND)
            }
        }
        val temp = File.createTempFile("ceri-inspect-", ".apk", cacheDir)
        val fileName = (uri.lastPathSegment?.substringAfterLast('/') ?: "secilen.apk")
            .replace(Regex("[^A-Za-z0-9._-]"), "_")
            .take(100)
            .ifBlank { "secilen.apk" }
        return try {
            contentResolver.openInputStream(uri)?.use { input ->
                FileOutputStream(temp).use { output -> copyBounded(input, output, MAX_APK) }
            } ?: error("APK okunamadı")

            val digest = sha256File(temp)
            val known = ThreatHashStore.loadForThreatDetection(filesDir)
            val exactHashThreatMatch = KnownThreatHashPolicy.matches(digest, known)
            val yaraResult = YaraNativeEngine.scanFile(
                applicationContext, temp,
                lowResourceMode = lowResourceMode,
                knownHashes = known
            )
            val embeddedHashThreats = yaraResult.knownHashMatches
            val threatMatch = exactHashThreatMatch || embeddedHashThreats.isNotEmpty()
            val actionableYaraMatches = yaraResult.matches.filterNot {
                it.severity.equals("test", ignoreCase = true)
            }
            var entries = 0
            var manifest = false
            var dex = false
            ZipFile(temp).use { zip ->
                val e = zip.entries()
                while (e.hasMoreElements()) {
                    val name = e.nextElement().name
                    entries++
                    if (name == "AndroidManifest.xml") manifest = true
                    if (Regex("classes(\\d*)\\.dex").matches(name)) dex = true
                }
            }

            @Suppress("DEPRECATION")
            val signingFlags = if (Build.VERSION.SDK_INT >= 28) {
                PackageManager.GET_SIGNING_CERTIFICATES
            } else {
                PackageManager.GET_SIGNATURES
            }
            val flags = PackageManager.GET_PERMISSIONS or signingFlags
            val packageInfo = packageManager.getPackageArchiveInfo(temp.absolutePath, flags)
            val requested = packageInfo?.requestedPermissions?.toList().orEmpty()
            val noteworthyPermissions = setOf(
                "android.permission.READ_SMS",
                "android.permission.RECEIVE_SMS",
                "android.permission.SEND_SMS",
                "android.permission.READ_CALL_LOG",
                "android.permission.WRITE_CALL_LOG",
                "android.permission.RECORD_AUDIO",
                "android.permission.CAMERA",
                "android.permission.READ_CONTACTS",
                "android.permission.WRITE_CONTACTS",
                "android.permission.REQUEST_INSTALL_PACKAGES",
                "android.permission.SYSTEM_ALERT_WINDOW",
                "android.permission.READ_PHONE_STATE",
                "android.permission.ACCESS_FINE_LOCATION"
            )
            val sensitive = requested.filter { it in noteworthyPermissions }
            @Suppress("DEPRECATION")
            val signerCertificates = if (Build.VERSION.SDK_INT >= 28) {
                packageInfo?.signingInfo?.apkContentsSigners?.toList()
            } else {
                packageInfo?.signatures?.toList()
            }
            val signerFingerprint = signerCertificates.orEmpty().mapNotNull { signature ->
                runCatching {
                    MessageDigest.getInstance("SHA-256").digest(signature.toByteArray())
                        .joinToString("") { "%02X".format(it) }
                }.getOrNull()
            }.distinct().sorted().takeIf { it.isNotEmpty() }?.joinToString(", ")

            val report = buildString {
                appendLine("Çeri APK tarama sonucu")
                if (threatMatch) {
                    appendLine("DOĞRULANMIŞ TEHDİT: Dosya veya arşiv girdisi doğrulanmış tehdit SHA-256 listesiyle eşleşti.")
                    appendLine("Dosya: $fileName")
                    appendLine("SHA-256: $digest")
                    embeddedHashThreats.forEach { appendLine("Arşiv girdisi: ${it.entryName} · SHA-256 ${it.sha256}") }
                } else {
                    appendLine("Doğrulanmış tehdit SHA-256 eşleşmesi bulunmadı.")
                }
                if (yaraResult.coverageIncomplete || yaraResult.error != null) {
                    appendLine("KAPSAM UYARISI: APK içeriğinin tamamı YARA-X tarafından incelenemedi. Dosya temiz kabul edilmedi.")
                }
                if (packageInfo == null || !manifest || !dex) {
                    appendLine("APK yapısı beklenen biçimde doğrulanamadı; bu durum tek başına zararlı olduğu anlamına gelmez.")
                }
                appendLine("Sıradan izinler, paket bileşenleri ve düşük güvenli YARA inceleme eşleşmeleri ana kullanıcı raporunda gösterilmez.")
            }
            ApkInspectionResult(report, threatMatch, digest, fileName)
        } catch (e: Exception) {
            ApkInspectionResult("APK incelenemedi: ${e.message ?: e.javaClass.simpleName}", false, "", fileName)
        } finally {
            temp.delete()
        }
    }

    private fun promptQuarantine(uri: Uri, result: ApkInspectionResult) {
        AlertDialog.Builder(this)
            .setTitle("Doğrulanmış tehdit eşleşmesi")
            .setMessage(
                "Seçilen APK'nın kendisi veya içindeki bir arşiv girdisi doğrulanmış tehdit listesiyle eşleşti. " +
                    "Önce dosyanın tamamını özel karantinaya kopyalamak ister misin? Orijinali silmek için ayrıca onay isteyeceğim.\n\nSHA-256: ${result.hash}"
            )
            .setNegativeButton("Şimdilik bırak", null)
            .setPositiveButton("Karantinaya al") { _, _ ->
                details.text = "Dosya özel karantinaya alınıyor…"
                executor.execute {
                    val message = try {
                        quarantineSelectedApk(uri, result)
                    } catch (e: Exception) {
                        "Karantinaya alma başarısız: ${e.message ?: e.javaClass.simpleName}"
                    }
                    runOnUiThread {
                        if (!isFinishing && !isDestroyed) {
                            details.text = message
                            if (message.startsWith("Doğrulanmış kopya karantinaya alındı:")) {
                                AlertDialog.Builder(this)
                                    .setTitle("Orijinali silmek istiyor musun?")
                                    .setMessage("Doğrulanmış karantina kopyası oluşturuldu. Orijinali silmeden hemen önce SHA-256 yeniden doğrulanacak. Seçtiğin APK'nın orijinalini silmek için ayrıca onay ver.")
                                    .setNegativeButton("Karantinada bırak", null)
                                    .setPositiveButton("Orijinali sil") { _, _ ->
                                        details.text = "Orijinal APK yeniden doğrulanıyor…"
                                        executor.execute {
                                            val deleted = runCatching {
                                                val verification = File.createTempFile("ceri-delete-verify-", ".apk", cacheDir)
                                                try {
                                                    contentResolver.openInputStream(uri)?.use { input ->
                                                        FileOutputStream(verification).use { output -> copyBounded(input, output, MAX_APK) }
                                                    } ?: error("Orijinal APK yeniden açılamadı.")
                                                    sha256File(verification) == result.hash &&
                                                        DocumentsContract.isDocumentUri(this, uri) &&
                                                        DocumentsContract.deleteDocument(contentResolver, uri)
                                                } finally {
                                                    verification.delete()
                                                }
                                            }.getOrDefault(false)
                                            runOnUiThread {
                                                if (!isFinishing && !isDestroyed) {
                                                    details.text = if (deleted) {
                                                        "Orijinal APK tekrar hash doğrulandıktan sonra silindi; karantina kopyası korundu."
                                                    } else {
                                                        "Orijinal APK değişmiş olabilir veya Android sağlayıcısı silmeye izin vermedi. Orijinal yerinde kaldı; karantina kopyası korundu."
                                                    }
                                                }
                                            }
                                        }
                                    }.show()
                            }
                        }
                    }
                }
            }
            .show()
    }

    private fun quarantineSelectedApk(uri: Uri, result: ApkInspectionResult): String {
        val directory = File(filesDir, "quarantine")
        if (!directory.exists() && !directory.mkdirs()) error("Özel karantina klasörü oluşturulamadı.")
        val safeName = result.fileName.replace(Regex("[^A-Za-z0-9._-]"), "_").take(100)
        val target = File(directory, "threat-${result.hash.take(12)}-$safeName")
        val temp = File(directory, target.name + ".tmp")
        try {
            contentResolver.openInputStream(uri)?.use { input ->
                FileOutputStream(temp).use { output -> copyBounded(input, output, MAX_APK) }
            } ?: error("Seçilen dosya yeniden açılamadı.")
            if (sha256File(temp) != result.hash) {
                error("Dosya kopyalanırken değişti; güvenlik için karantina tamamlanmadı.")
            }
            if (target.exists()) target.delete()
            if (!temp.renameTo(target)) error("Karantina dosyası kaydedilemedi.")
        } finally {
            temp.delete()
        }

        return "Doğrulanmış kopya karantinaya alındı: ${target.name}"
    }

    private fun showQuarantine() {
        val dir = File(filesDir, "quarantine")
        val files = dir.listFiles()?.filter { it.isFile && !it.name.endsWith(".tmp") } ?: emptyList()
        if (files.isEmpty()) {
            AlertDialog.Builder(this).setTitle("Karantina")
                .setMessage("Karantina boş. Bilinen tehdit eşleşmesi olan bir APK'yı inceleyip onaylayarak buraya taşıyabilirsin.")
                .setPositiveButton("Tamam", null).show()
            return
        }
        AlertDialog.Builder(this).setTitle("Karantina")
            .setItems(files.map { "${it.name} (${it.length()} bayt)" }.toTypedArray()) { _, i ->
                val selected = files[i]
                AlertDialog.Builder(this)
                    .setTitle(selected.name)
                    .setItems(arrayOf("Geri yükle…", "Kalıcı olarak sil", "Vazgeç")) { _, action ->
                        when (action) {
                            0 -> restoreQuarantineFile(selected)
                            1 -> AlertDialog.Builder(this)
                                .setMessage("Bu karantina kopyasını kalıcı olarak silmek istiyor musun?")
                                .setNegativeButton("Vazgeç", null)
                                .setPositiveButton("Sil") { _, _ ->
                                    details.text = if (selected.delete()) "Karantina kopyası silindi." else "Silinemedi."
                                    databaseStatusText.text = ThreatHashStore.describe(filesDir) + "\n\n" + DomainBlocklist.describe(this)
                                }.show()
                        }
                    }.show()
            }.setNegativeButton("Kapat", null).show()
    }

    private fun restoreQuarantineFile(file: File) {
        pendingRestoreFile = file
        val suggestedName = file.name.substringAfter('-', file.name).substringAfter('-', file.name)
        val intent = Intent(Intent.ACTION_CREATE_DOCUMENT).apply {
            addCategory(Intent.CATEGORY_OPENABLE)
            type = "application/vnd.android.package-archive"
            putExtra(Intent.EXTRA_TITLE, suggestedName)
        }
        startActivityForResult(intent, REQ_RESTORE)
    }

    private fun readBounded(input: java.io.InputStream, limit: Long): String {
        val out = ByteArrayOutputStream()
        copyBounded(input, out, limit)
        return out.toString(Charsets.UTF_8.name())
    }

    private fun copyBounded(input: java.io.InputStream, output: java.io.OutputStream, limit: Long) {
        var total = 0L
        val buffer = ByteArray(8192)
        while (true) {
            val n = input.read(buffer)
            if (n < 0) break
            total += n
            require(total <= limit) { "Dosya boyut sınırını aşıyor." }
            output.write(buffer, 0, n)
        }
    }

    private fun card() = LinearLayout(this).apply {
        orientation = LinearLayout.VERTICAL
        background = rounded(panel, 18)
    }

    private fun label(value: String, size: Float, color: Int, bold: Boolean) = TextView(this).apply {
        text = value
        textSize = size
        setTextColor(color)
        if (bold) typeface = Typeface.DEFAULT_BOLD
    }

    private fun space(height: Int) = View(this).apply { layoutParams = LinearLayout.LayoutParams(1, dp(height)) }
    private fun spaceView(width: Int) = View(this).apply { layoutParams = LinearLayout.LayoutParams(dp(width), 1) }
    private fun dp(value: Int): Int = (value * resources.displayMetrics.density).toInt()

    private fun rounded(color: Int, radius: Int, stroke: Int? = null): GradientDrawable =
        GradientDrawable().apply {
            setColor(color)
            cornerRadius = dp(radius).toFloat()
            if (stroke != null) setStroke(dp(1), stroke)
        }

    override fun onTrimMemory(level: Int) {
        super.onTrimMemory(level)
        if (level >= TRIM_MEMORY_RUNNING_LOW && bilgeNativeHandle != 0L && !isBilgeBusy) {
            unloadBilgeModel()
        }
    }

    override fun onDestroy() {
        cancelRequested = true
        // Disconnect an active HTTP read as Future.cancel(true) alone may not interrupt it.
        BilgeModelStore.cancelDownload()
        bilgeDownloadFuture?.cancel(true)
        bilgeDownloadFuture = null
        val handle = bilgeNativeHandle
        bilgeNativeHandle = 0L
        bilgeTaskClassifier = null
        if (handle != 0L) {
            runCatching {
                taskExecutor.execute { BilgeEmbeddingNative.nativeReleaseModel(handle) }
            }
        }
        taskExecutor.shutdown()
        window.clearFlags(android.view.WindowManager.LayoutParams.FLAG_KEEP_SCREEN_ON)
        executor.shutdownNow()
        databaseExecutor.shutdownNow()
        auditExecutor.shutdownNow()
        super.onDestroy()
    }

    companion object {
        private const val SCAN_SETTINGS = "ceri_scan_settings"
        private const val KEY_LIGHT_THEME = "light_theme_enabled"
        private const val KEY_THEME_MODE = "theme_mode"
        private const val KEY_DEEP_SCAN = "deep_scan_enabled"
        private const val KEY_AUTO_SCAN_ENABLED = "auto_scan_enabled"
        private const val KEY_LAST_SCAN_AT = "last_scan_at"
        private const val KEY_APP_AUDIT_DISCLOSURE_ACK = "app_audit_disclosure_ack"
        private const val MONITOR = "ceri_automatic_scan"
        private const val THREAT_DATABASE_WORK = "ceri_daily_threat_database_update"
        private const val REQ_STORAGE = 201
        private const val REQ_LEGACY_STORAGE = 202
        private const val REQ_APK = 203
        private const val REQ_HASH = 204
        private const val REQ_RESTORE = 205
        private const val REQ_NOTIFICATIONS = 206
        private const val REQ_DOMAIN_LIST = 207
        private const val REQ_YARA_RULES = 208
        private const val REQ_VPN = 209
        private const val REQ_OVERLAY = 210
        private const val MAX_APK = 200L * 1024L * 1024L
    }
}
