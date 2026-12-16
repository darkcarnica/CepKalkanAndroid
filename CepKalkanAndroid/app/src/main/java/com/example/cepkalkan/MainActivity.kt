package com.example.cepkalkan

import android.Manifest
import android.app.Activity
import android.app.ActivityManager
import android.app.AlertDialog
import android.content.Intent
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
import android.view.ViewGroup
import android.widget.Button
import android.widget.EditText
import android.widget.LinearLayout
import android.widget.ImageView
import android.widget.ProgressBar
import android.widget.ScrollView
import android.widget.TextView
import android.widget.Toast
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

    // Premium security-center palette: deep graphite navy, restrained teal and cool blue.
    private val bg = Color.rgb(7, 13, 24)
    private val panel = Color.rgb(17, 29, 46)
    private val mint = Color.rgb(70, 211, 188)
    private val muted = Color.rgb(145, 165, 187)
    private val white = Color.rgb(241, 247, 253)

    override fun onCreate(savedInstanceState: Bundle?) {
        super.onCreate(savedInstanceState)
        deepScanEnabled = getSharedPreferences(SCAN_SETTINGS, MODE_PRIVATE).getBoolean(KEY_DEEP_SCAN, false)
        buildDashboard()
        scheduleThreatDatabaseUpdates()
        refreshThreatDatabase(force = false)
        handleSharedUrl(intent)
        if (automaticScansEnabled()) {
            if (hasStorageAccess()) {
                scheduleAutomaticScans()
                startScan(DeviceScanMode.QUICK)
            } else {
                showAccessExplanation()
            }
        }
    }

    private fun buildDashboard() {
        val scroll = ScrollView(this).apply { isFillViewport = true }
        val page = LinearLayout(this).apply {
            orientation = LinearLayout.VERTICAL
            setPadding(dp(18), dp(24), dp(18), dp(30))
            setBackgroundColor(bg)
        }
        scroll.addView(page)

        // Brand header
        val header = LinearLayout(this).apply {
            orientation = LinearLayout.HORIZONTAL
            gravity = Gravity.CENTER_VERTICAL
        }
        val brandMark = ImageView(this).apply {
            setImageResource(R.mipmap.ceri_icon)
            scaleType = ImageView.ScaleType.CENTER_INSIDE
            contentDescription = "Çeri uygulama logosu"
            setPadding(dp(4), dp(4), dp(4), dp(4))
            background = rounded(Color.rgb(19, 57, 82), 16, Color.rgb(49, 120, 156))
        }
        header.addView(brandMark, LinearLayout.LayoutParams(dp(48), dp(48)))
        val brandText = LinearLayout(this).apply {
            orientation = LinearLayout.VERTICAL
            setPadding(dp(11), 0, 0, 0)
            addView(label("ÇERİ", 20f, white, true))
            addView(label("MOBİL GÜVENLİK", 9f, muted, true))
        }
        header.addView(brandText, LinearLayout.LayoutParams(0, -2, 1f))
        val versionTag = label("ANDROID", 10f, mint, true).apply {
            background = rounded(Color.rgb(22, 45, 65), 10)
            setPadding(dp(10), dp(7), dp(10), dp(7))
        }
        header.addView(versionTag)
        page.addView(header)
        page.addView(space(22))

        page.addView(label("Güvenlik merkezine", 25f, white, true))
        page.addView(label("hoş geldin.", 25f, white, true))
        page.addView(space(7))
        page.addView(label("Cihazını, dosyalarını ve bağlantılarını tek yerden kontrol et.", 13f, muted, false))
        page.addView(space(18))

        // Honest protection status: no synthetic numeric score.
        val overview = card().apply {
            setPadding(dp(16), dp(16), dp(16), dp(16))
            background = rounded(Color.rgb(17, 37, 56), 20, Color.rgb(35, 88, 119))
        }
        val overviewRow = LinearLayout(this).apply {
            orientation = LinearLayout.HORIZONTAL
            gravity = Gravity.CENTER_VERTICAL
        }
        val shield = label("✓", 29f, mint, true).apply {
            gravity = Gravity.CENTER
            background = rounded(Color.rgb(14, 67, 77), 30)
        }
        overviewRow.addView(shield, LinearLayout.LayoutParams(dp(58), dp(58)))
        val overviewText = LinearLayout(this).apply {
            orientation = LinearLayout.VERTICAL
            setPadding(dp(13), 0, 0, 0)
        }
        overviewText.addView(label("KORUMA DURUMU", 10f, mint, true))
        protectionStatusLabel = label(
            if (getSharedPreferences(SCAN_SETTINGS, MODE_PRIVATE).getLong(KEY_LAST_SCAN_AT, 0L) > 0L)
                "SON TARAMA KAYDI VAR" else "İLK TARAMA BEKLENİYOR",
            15f, white, true
        )
        overviewText.addView(space(5))
        overviewText.addView(protectionStatusLabel)
        overviewText.addView(space(4))
        protectionStatusSub = label(
            getSharedPreferences(SCAN_SETTINGS, MODE_PRIVATE).getLong(KEY_LAST_SCAN_AT, 0L)
                .takeIf { it > 0L }?.let { "Son kontrol: " + formatLastScan(it) }
                ?: "Akıllı tarama ile dosyaları ve görünür uygulamaları kontrol et.",
            11f, muted, false
        )
        overviewText.addView(protectionStatusSub)
        overviewRow.addView(overviewText, LinearLayout.LayoutParams(0, -2, 1f))
        overview.addView(overviewRow)
        page.addView(overview)
        page.addView(space(14))

        // Task commands: actions only, no chat transcript or free-form model responses.
        val taskPanel = card().apply { setPadding(dp(15), dp(14), dp(15), dp(14)) }
        taskPanel.addView(label("GÖREV KOMUTU", 11f, mint, true))
        taskPanel.addView(space(5))
        taskPanel.addView(label(
            "Türkçe komut yaz. Çeri yalnızca desteklenen güvenlik görevlerini çalıştırır; sohbet etmez.",
            11f, muted, false
        ))
        taskPanel.addView(space(9))
        taskCommandInput = EditText(this).apply {
            hint = "Örn. Telefonumu derinlemesine tara"
            setHintTextColor(muted)
            setTextColor(white)
            textSize = 14f
            inputType = InputType.TYPE_CLASS_TEXT or InputType.TYPE_TEXT_FLAG_CAP_SENTENCES
            minLines = 1
            maxLines = 2
            setPadding(dp(12), dp(10), dp(12), dp(10))
            background = rounded(Color.rgb(12, 24, 39), 12, Color.rgb(54, 76, 102))
        }
        taskPanel.addView(taskCommandInput, LinearLayout.LayoutParams(-1, -2))
        taskPanel.addView(space(9))
        val runTaskButton = Button(this).apply {
            text = "GÖREVİ ÇALIŞTIR"
            textSize = 12f
            isAllCaps = false
            setTextColor(Color.rgb(5, 23, 34))
            typeface = Typeface.DEFAULT_BOLD
            background = rounded(mint, 12)
            setOnClickListener { executeTaskCommand(taskCommandInput.text?.toString().orEmpty()) }
        }
        taskPanel.addView(runTaskButton, LinearLayout.LayoutParams(-1, dp(45)))
        taskPanel.addView(space(6))
        taskPanel.addView(label("Örnek: Hızlı tara · Derin tara · URL kontrol et · Wi-Fi güvenliğini incele",
            10f, muted, false))
        page.addView(taskPanel)
        page.addView(space(10))

        // Optional Bilge semantic matching. There is no chat or text generation.
        val bilgePanel = card().apply { setPadding(dp(15), dp(13), dp(15), dp(13)) }
        bilgePanel.addView(label("BİLGE · ANLAMSAL GÖREV EŞLEŞTİRME", 11f, mint, true))
        bilgePanel.addView(space(5))
        bilgePanel.addView(label(
            "İsteğe bağlı, cihaz üzerinde Türkçe komut benzerliği. Sohbet etmez ve kendi başına işlem yapmaz. Model yoksa temel komutlar çalışmaya devam eder.",
            11f, muted, false
        ))
        bilgePanel.addView(space(7))
        bilgeStatusText = label(
            if (BilgeModelStore.modelExists(this)) "Bilge modeli kurulu · henüz yüklenmedi."
            else "Bilge kapalı · temel komut yönlendirmesi etkin.",
            10f, muted, false
        )
        bilgePanel.addView(bilgeStatusText)
        bilgePanel.addView(space(8))
        bilgeModelButton = Button(this).apply {
            text = "BİLGE MODELİNİ İNDİR / AÇ"
            textSize = 11f
            isAllCaps = false
            setTextColor(white)
            background = rounded(Color.rgb(35, 65, 91), 12, Color.rgb(58, 104, 137))
            setOnClickListener { onBilgeModelButtonClicked() }
        }
        bilgePanel.addView(bilgeModelButton, LinearLayout.LayoutParams(-1, dp(43)))
        bilgePanel.addView(space(5))
        bilgePanel.addView(label(BilgeModelStore.ATTRIBUTION, 11f, mint, true).apply {
            setPadding(dp(4), dp(7), dp(4), dp(4))
            paintFlags = paintFlags or android.graphics.Paint.UNDERLINE_TEXT_FLAG
            contentDescription = "Built with Bilge lisans ve atıf bilgilerini aç"
            setOnClickListener {
                runCatching {
                    startActivity(Intent(Intent.ACTION_VIEW, Uri.parse("https://bilge.gov.tr/license")))
                }
            }
        })
        page.addView(bilgePanel)
        page.addView(space(14))

        // Smart scan panel
        val scanPanel = card().apply {
            setPadding(dp(17), dp(17), dp(17), dp(17))
        }
        val scanHeader = LinearLayout(this).apply {
            orientation = LinearLayout.HORIZONTAL
            gravity = Gravity.CENTER_VERTICAL
        }
        scanHeader.addView(label("✦", 21f, mint, true))
        val scanHeading = LinearLayout(this).apply {
            orientation = LinearLayout.VERTICAL
            setPadding(dp(9), 0, 0, 0)
            addView(label("SMART SCAN", 15f, white, true))
            addView(label("Dosyalar + yüklü uygulama ayarları", 11f, muted, false))
        }
        scanHeader.addView(scanHeading, LinearLayout.LayoutParams(0, -2, 1f))
        scanPanel.addView(scanHeader)
        scanPanel.addView(space(14))

        status = label("Akıllı tarama başlatılmaya hazır.", 14f, white, true)
        scanPanel.addView(status)
        scanPanel.addView(space(9))
        progressBar = ProgressBar(this, null, android.R.attr.progressBarStyleHorizontal).apply {
            max = 100
            progress = 0
            progressTintList = android.content.res.ColorStateList.valueOf(mint)
            progressBackgroundTintList = android.content.res.ColorStateList.valueOf(0xFF35445A.toInt())
            visibility = View.GONE
        }
        scanPanel.addView(progressBar, LinearLayout.LayoutParams(-1, dp(7)))
        scanPanel.addView(space(7))
        progressDetails = label("Hızlı tarama önerilir; derin tarama tüm erişilebilir dosyaları okur.", 10f, muted, false)
        scanPanel.addView(progressDetails)
        scanPanel.addView(space(12))

        scanModeButton = Button(this).apply {
            textSize = 11f
            isAllCaps = false
            setTextColor(white)
            background = rounded(Color.rgb(39, 54, 73), 12)
            setOnClickListener {
                if (!isScanning) {
                    deepScanEnabled = !deepScanEnabled
                    getSharedPreferences(SCAN_SETTINGS, MODE_PRIVATE)
                        .edit().putBoolean(KEY_DEEP_SCAN, deepScanEnabled).apply()
                    updateScanModeButton()
                    details.text = if (deepScanEnabled) {
                        "Derin tarama seçildi. Erişilebilir tüm dosyalar tam SHA-256 ile okunacak; depolama boyutuna göre uzun sürebilir."
                    } else {
                        "Hızlı tarama seçildi. Tüm dosyalar listelenir; çalıştırılabilirler, uygulama paketleri, arşivler ve belgeler tam incelenir."
                    }
                }
            }
        }
        scanPanel.addView(scanModeButton, LinearLayout.LayoutParams(-1, dp(42)))
        scanPanel.addView(space(9))
        updateScanModeButton()

        scanButton = Button(this).apply {
            text = "AKILLI TARAMAYI BAŞLAT  →"
            textSize = 13f
            isAllCaps = false
            setTextColor(Color.rgb(5, 23, 34))
            typeface = Typeface.DEFAULT_BOLD
            background = rounded(mint, 14)
            setOnClickListener { startSmartScan() }
        }
        scanPanel.addView(scanButton, LinearLayout.LayoutParams(-1, dp(52)))
        cancelButton = Button(this).apply {
            text = "TARAMAYI DURDUR"
            textSize = 12f
            isAllCaps = false
            setTextColor(white)
            background = rounded(Color.rgb(150, 55, 70), 13)
            visibility = View.GONE
            setOnClickListener {
                cancelRequested = true
                text = "DURDURMA İSTEĞİ GÖNDERİLDİ…"
                isEnabled = false
                status.text = "Tarama güvenli şekilde durduruluyor…"
            }
        }
        scanPanel.addView(space(8))
        scanPanel.addView(cancelButton, LinearLayout.LayoutParams(-1, dp(44)))
        page.addView(scanPanel)
        page.addView(space(21))

        page.addView(label("KORUMA KATMANLARI", 11f, muted, true))
        page.addView(space(9))
        val tiles = LinearLayout(this).apply { orientation = LinearLayout.VERTICAL }
        val row1 = LinearLayout(this).apply { orientation = LinearLayout.HORIZONTAL }
        row1.addView(featureTile("⌕", "Dosya taraması", "SHA-256 · YARA-X", "TARAMA", Color.rgb(43, 173, 218)) {
            if (hasStorageAccess()) startScan(if (deepScanEnabled) DeviceScanMode.DEEP else DeviceScanMode.QUICK)
            else showAccessExplanation()
        }, LinearLayout.LayoutParams(0, dp(132), 1f))
        row1.addView(spaceView(10))
        row1.addView(featureTile("◎", "Bağlantı kontrolü", "URL risk incelemesi", "KONTROL ET", Color.rgb(92, 159, 245)) {
            promptUrlCheck()
        }, LinearLayout.LayoutParams(0, dp(132), 1f))
        tiles.addView(row1)
        tiles.addView(space(10))

        val row2 = LinearLayout(this).apply { orientation = LinearLayout.HORIZONTAL }
        row2.addView(featureTile("⌁", "Wi-Fi güvenliği", "Bağlı ağı incele", "AĞI TARA", Color.rgb(78, 191, 166)) {
            inspectWifiSecurity()
        }, LinearLayout.LayoutParams(0, dp(132), 1f))
        row2.addView(spaceView(10))
        val messageTile = featureTile("✉", "Dolandırıcılık", "Mesaj metnini cihazda denetle", messageProtectionStatus(), Color.rgb(229, 167, 83)) {
            promptMessageCheck()
        }
        messageStatusBadge = messageTile.getChildAt(6) as TextView
        row2.addView(messageTile, LinearLayout.LayoutParams(0, dp(132), 1f))
        tiles.addView(row2)
        tiles.addView(space(10))

        val row3 = LinearLayout(this).apply { orientation = LinearLayout.HORIZONTAL }
        val downloadTile = featureTile("↓", "Dosya izleme", "İndirme + toplu değişim", if (DownloadProtectionService.isRunning(this)) "İZLENİYOR" else "KAPALI", Color.rgb(135, 155, 245)) {
            toggleDownloadProtection()
        }
        downloadStatusBadge = downloadTile.getChildAt(6) as TextView
        row3.addView(downloadTile, LinearLayout.LayoutParams(0, dp(132), 1f))
        row3.addView(spaceView(10))
        val dnsTile = featureTile("◉", "DNS koruması", "Alan adı engelleme", if (LocalDnsFilterVpnService.isRunning(this)) "ETKİN" else "KAPALI", Color.rgb(93, 191, 216)) {
            toggleLocalDnsFilter()
        }
        dnsStatusBadge = dnsTile.getChildAt(6) as TextView
        row3.addView(dnsTile, LinearLayout.LayoutParams(0, dp(132), 1f))
        tiles.addView(row3)
        page.addView(tiles)
        page.addView(space(21))

        page.addView(label("TARAMA ÖZETİ", 11f, muted, true))
        page.addView(space(9))
        val stats = LinearLayout(this).apply { orientation = LinearLayout.HORIZONTAL }
        val c1 = metricCard("OKUNAN VERİ", "0 MB")
        val c2 = metricCard("DOSYA", "0")
        val c3 = metricCard("TEHDİT EŞLEŞMESİ", "0")
        stats.addView(c1, LinearLayout.LayoutParams(0, dp(91), 1f))
        stats.addView(spaceView(7))
        stats.addView(c2, LinearLayout.LayoutParams(0, dp(91), 1f))
        stats.addView(spaceView(7))
        stats.addView(c3, LinearLayout.LayoutParams(0, dp(91), 1f))
        page.addView(stats)
        totalValue = c1.getChildAt(2) as TextView
        filesValue = c2.getChildAt(2) as TextView
        matchValue = c3.getChildAt(2) as TextView
        page.addView(space(10))

        val databaseCard = card().apply { setPadding(dp(14), dp(13), dp(14), dp(13)) }
        databaseCard.addView(label("TEHDİT VERİTABANI", 10f, mint, true))
        databaseCard.addView(space(5))
        databaseStatusText = label(ThreatHashStore.describe(filesDir) + "\n\n" + DomainBlocklist.describe(this), 11f, muted, false)
        databaseCard.addView(databaseStatusText)
        page.addView(databaseCard)
        page.addView(space(20))

        val advancedHeader = LinearLayout(this).apply {
            orientation = LinearLayout.HORIZONTAL
            gravity = Gravity.CENTER_VERTICAL
        }
        advancedHeader.addView(label("GELİŞMİŞ ARAÇLAR", 11f, muted, true), LinearLayout.LayoutParams(0, -2, 1f))
        val advancedToggle = Button(this).apply {
            text = "GÖSTER  +"
            textSize = 10f
            isAllCaps = false
            setTextColor(mint)
            background = rounded(Color.rgb(24, 46, 65), 11)
        }
        advancedHeader.addView(advancedToggle)
        page.addView(advancedHeader)
        val advancedTools = LinearLayout(this).apply {
            orientation = LinearLayout.VERTICAL
            visibility = View.GONE
        }
        advancedTools.addView(space(9))
        addAction(advancedTools, "Yüklü uygulamaları denetle", "Riskli izin birleşimleri, uygulama imzaları ve paket ayarlarını incele") { runInstalledAppAudit() }
        addAction(advancedTools, "Tehdit listelerini şimdi güncelle", "SHA-256 ve zararlı alan adı kaynaklarını yenile") { refreshThreatDatabase(force = true) }
        addAction(advancedTools, "YARA-X kurallarını içe aktar", "Özel .yar dosyalarını cihazda doğrula ve ekle") { chooseYaraRules() }
        addAction(advancedTools, "YARA-X motorunu test et", "Zararsız test işaretiyle motoru doğrula") { runYaraSelfTest() }
        addAction(advancedTools, "Web Risk API anahtarını ayarla", "Anahtarı Android Keystore ile şifreli sakla") { promptWebRiskKey() }
        addAction(advancedTools, "Alan adı engel listesi içe aktar", "Hosts / domain metin dosyasını yükle") { chooseDomainList() }
        addAction(advancedTools, "APK dosyasını incele", "Seçilen APK için statik güvenlik kontrolü") { chooseApk() }
        addAction(advancedTools, "SHA-256 tehdit listesi", "Ek bir yerel imza listesini içe aktar") { chooseHashList() }
        addAction(advancedTools, "Karantina", "Uygulamanın ayırdığı dosya kopyalarını yönet") { showQuarantine() }
        addAction(advancedTools, "Otomatik taramayı aç / kapat", "Uygulama açılışında ve 12 saatlik arka plan taramasını yönet") {
            toggleAutomaticScans()
        }
        if ((applicationInfo.flags and android.content.pm.ApplicationInfo.FLAG_DEBUGGABLE) != 0) {
            addAction(advancedTools, "Bilgi tabanı araması", "Bilge RAG yerel bağlantı testi; USB ile bilgisayara bağlanır") {
                startActivity(Intent(this, CeriRagActivity::class.java))
            }
        }
        page.addView(advancedTools)
        advancedToggle.setOnClickListener {
            val expanded = advancedTools.visibility != View.VISIBLE
            advancedTools.visibility = if (expanded) View.VISIBLE else View.GONE
            advancedToggle.text = if (expanded) "GİZLE  −" else "GÖSTER  +"
        }
        page.addView(space(18))

        page.addView(label("SONUÇ VE AYRINTILAR", 11f, muted, true))
        page.addView(space(8))
        val resultCard = card().apply { setPadding(dp(15), dp(14), dp(15), dp(14)) }
        details = label("Tarama sonuçları ve güvenlik uyarıları burada görüntülenir.", 12f, white, false)
        details.setTextIsSelectable(true)
        resultCard.addView(details)
        page.addView(resultCard)
        page.addView(space(17))
        page.addView(label(
            "Çeri, Android'in erişime açtığı depolama alanlarını ve görünür uygulama paketlerini inceler. Özel uygulama verileri ile korumalı sistem alanları taranamaz. DNS filtreleme IPv4 üzerinden UDP DNS sorgularıyla sınırlıdır; IPv6 DNS ve uygulamaların kendi şifreli DNS (DoH) bağlantıları incelenemez. Mesaj güvenliği kontrolü yalnızca kullanıcının yapıştırdığı veya paylaştığı metinleri analiz eder. İndirme izleme yalnızca etkinleştirildiğinde erişilebilir ortak indirme klasörlerini kapsar; sistem genelinde anlık dosya koruması sağlamaz. Tespitler mevcut tehdit verileri ve analiz kurallarıyla sınırlıdır; tüm zararlı yazılımların bulunacağı garanti edilemez.",
            10f, muted, false
        ))

        setContentView(scroll)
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
            isClickable = true
            isFocusable = true
            setOnClickListener { action() }
        }
        val icon = label(glyph, 23f, accent, true).apply {
            gravity = Gravity.CENTER
            background = rounded(Color.rgb(31, 47, 67), 13)
        }
        tile.addView(icon, LinearLayout.LayoutParams(dp(38), dp(38)))
        tile.addView(space(8))
        tile.addView(label(title, 13f, white, true))
        tile.addView(space(3))
        tile.addView(label(subtitle, 10f, muted, false))
        tile.addView(space(6))
        tile.addView(label(badge, 9f, accent, true))
        return tile
    }

    private fun formatLastScan(timestamp: Long): String =
        java.text.SimpleDateFormat("dd MMM HH:mm", java.util.Locale("tr", "TR")).format(java.util.Date(timestamp))

    override fun onResume() {
        super.onResume()
        refreshProtectionBadges()
        if (::databaseStatusText.isInitialized) {
            databaseStatusText.text = ThreatHashStore.describe(filesDir) + "\n\n" + DomainBlocklist.describe(this)
        }
    }

    private fun refreshProtectionBadges() {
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

    private fun showAccessExplanation() {
        val message = if (Build.VERSION.SDK_INT >= 30) {
            "Otomatik tarama için Android'in 'Tüm dosyalara erişim' izni gerekiyor. Bu izin, bağlı SD kartın erişilebilir dosyalarını da taramamızı sağlar; Android/data ve diğer uygulamaların özel verilerine erişim vermez. İzin ekranında Çeri için erişimi aç."
        } else {
            "Otomatik tarama için paylaşılan depolama okuma izni gerekiyor."
        }
        AlertDialog.Builder(this)
            .setTitle("Çeri için depolama erişimi")
            .setMessage(message)
            .setNegativeButton("Şimdi değil", null)
            .setPositiveButton("İzin ekranını aç") { _, _ -> requestStorageAccess() }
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
                    startDownloadProtectionNow()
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
                if (granted) startDownloadProtectionNow()
                else details.text = "Bildirim izni verilmedi; indirme izleyicisi başlatılmadı."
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
                startDownloadProtectionNow()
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
        if (!force && !ThreatHashStore.shouldRefreshOnline(filesDir) && !DomainBlocklist.shouldRefreshOnline(this)) {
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
            val hashResult = runCatching { ThreatFeedUpdater.update(applicationContext).message }
            val domainResult = runCatching { DomainThreatFeedUpdater.update(applicationContext).message }
            val result = buildString {
                appendLine(hashResult.getOrElse { "SHA-256 kaynağı güncellenemedi: ${it.message ?: it.javaClass.simpleName}" })
                appendLine(domainResult.getOrElse { "Alan adı kaynağı güncellenemedi: ${it.message ?: it.javaClass.simpleName}" })
                if (hashResult.isFailure || domainResult.isFailure) appendLine("Hata durumunda önceki doğrulanmış veri korunur.")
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
            details.text = "Uygulama açılışındaki ve 12 saatlik arka plan taraması kapatıldı. Manuel tarama istediğin zaman kullanılabilir."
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
        status.text = "Otomatik tarama açıldı"
        details.text = "Uygulama açılışında hızlı tarama ve yaklaşık 12 saatte bir arka plan taraması etkinleştirildi."
        startScan(DeviceScanMode.QUICK)
    }

    private fun scheduleAutomaticScans() {
        if (Build.VERSION.SDK_INT >= 33 &&
            checkSelfPermission(Manifest.permission.POST_NOTIFICATIONS) != PackageManager.PERMISSION_GRANTED
        ) {
            requestPermissions(arrayOf(Manifest.permission.POST_NOTIFICATIONS), REQ_NOTIFICATIONS)
        }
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
                if (isScanning) {
                    cancelRequested = true
                    cancelButton.text = "DURDURMA İSTEĞİ GÖNDERİLDİ…"
                    cancelButton.isEnabled = false
                    status.text = "Tarama güvenli şekilde durduruluyor…"
                    details.text = "Durdurma isteği tarama motoruna iletildi."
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

    private fun startScan(mode: DeviceScanMode = if (deepScanEnabled) DeviceScanMode.DEEP else DeviceScanMode.QUICK, includeAppAudit: Boolean = false) {
        if (isScanning) return
        if (!hasStorageAccess()) { showAccessExplanation(); return }
        isScanning = true
        activeScanMode = mode
        cancelRequested = false
        window.addFlags(android.view.WindowManager.LayoutParams.FLAG_KEEP_SCREEN_ON)
        scanButton.isEnabled = false
        scanModeButton.isEnabled = false
        scanButton.text = if (includeAppAudit) "AKILLI TARAMA SÜRÜYOR…" else if (mode == DeviceScanMode.DEEP) "DERİN TARAMA SÜRÜYOR…" else "HIZLI TARAMA SÜRÜYOR…"
        cancelButton.visibility = View.VISIBLE
        cancelButton.isEnabled = true
        cancelButton.text = "TARAMAYI DURDUR"
        progressBar.visibility = View.VISIBLE
        progressBar.isIndeterminate = false
        progressBar.progress = 0
        progressDetails.text = if (mode == DeviceScanMode.DEEP) "Derin tarama hazırlanıyor…" else "Hızlı tarama hazırlanıyor…"
        status.text = if (includeAppAudit) "Akıllı tarama başlatılıyor…" else if (mode == DeviceScanMode.DEEP) "Derin tarama başlatılıyor…" else "Hızlı tarama başlatılıyor…"
        protectionStatusLabel.text = "TARAMA DEVAM EDİYOR"
        protectionStatusSub.text = if (includeAppAudit) "Dosyalar ve görünür uygulamalar denetleniyor." else "Depolama dosyaları denetleniyor."
        details.text = if (mode == DeviceScanMode.DEEP) "Erişilebilir tüm dosyaların içeriği SHA-256 ile okunacak." else "Tüm dosyalar listelenecek; uygulama paketleri, çalıştırılabilir dosyalar, arşivler ve belgeler tam içerik kontrolünden geçecek."
        executor.execute {
            val result = try {
                DeviceStorageScanner.scan(this, { cancelRequested }, mode) { p ->
                    runOnUiThread { updateProgress(p) }
                }
            } catch (e: Exception) { null }
            var appAuditCompleted = !includeAppAudit
            var appAuditCancelled = false
            val appAuditReport = if (includeAppAudit && result != null && !result.cancelled && !cancelRequested) {
                runOnUiThread {
                    status.text = "Yüklü uygulamaların güvenlik ayarları inceleniyor…"
                    progressDetails.text = "Dosya taraması bitti. Görünür uygulama izinleri ve paket ayarları kontrol ediliyor."
                }
                runCatching {
                    val audit = InstalledAppAuditor.audit(applicationContext) { cancelRequested }
                    appAuditCancelled = audit.cancelled
                    appAuditCompleted = !audit.cancelled && !cancelRequested
                    audit.toReport()
                }.getOrElse {
                    appAuditCompleted = false
                    "Yüklü uygulama denetimi tamamlanamadı: " + (it.message ?: it.javaClass.simpleName)
                }
            } else null
            runOnUiThread {
                isScanning = false
                window.clearFlags(android.view.WindowManager.LayoutParams.FLAG_KEEP_SCREEN_ON)
                scanButton.isEnabled = true
                scanModeButton.isEnabled = true
                scanButton.text = "YENİDEN AKILLI TARA  →"
                cancelButton.visibility = View.GONE
                cancelButton.isEnabled = true
                // Stop the indeterminate animation on every terminal path (success, partial, cancel, or error).
                progressBar.isIndeterminate = false
                if (result == null) {
                    progressBar.progress = 0
                    status.text = "Tarama tamamlanamadı"
                    progressDetails.text = "Tarama sırasında beklenmeyen bir hata oluştu."
                    details.text = "Tarama sırasında beklenmeyen bir hata oluştu."
                    protectionStatusLabel.text = "TARAMA BAŞARISIZ"
                    protectionStatusSub.text = "Ayrıntılar ve hata bilgisi kontrol edilmeli."
                } else {
                    val userCancelled = result.cancelled || appAuditCancelled || cancelRequested
                    val overallPartial = result.isPartial || !appAuditCompleted || userCancelled
                    status.text = when {
                        userCancelled -> "Tarama durduruldu"
                        overallPartial && includeAppAudit -> "Akıllı tarama kısmi tamamlandı"
                        overallPartial -> "Tarama kısmi tamamlandı"
                        includeAppAudit -> "Akıllı tarama tamamlandı"
                        else -> "Depolama taraması tamamlandı"
                    }
                    progressBar.progress = if (overallPartial) 0 else 100
                    progressDetails.text = if (overallPartial) {
                        if (appAuditCancelled || (includeAppAudit && !appAuditCompleted)) {
                            "Uygulama denetimi tamamlanmadan durdu veya hata verdi. Ayrıntılar raporda."
                        } else {
                            "Bazı klasörler Android tarafından kısıtlanmış veya okunamamış olabilir. Ayrıntılar raporda."
                        }
                    } else if (result.mode == DeviceScanMode.QUICK) {
                        "Hızlı tarama tamamlandı. Kapsam ve atlanan dosya sayısı sonuç raporunda."
                    } else {
                        "Derin tarama tamamlandı; erişilebilir dosyaların tam içerik kontrolü bitti."
                    }
                    totalValue.text = "${result.contentBytesRead / (1024L * 1024L)} MB"
                    filesValue.text = result.filesSeen.toString()
                    matchValue.text = result.matches.toString()
                    details.text = result.report() + (appAuditReport?.let { "\n\n" + it } ?: "")
                    val completedAt = System.currentTimeMillis()
                    if (!overallPartial) {
                        getSharedPreferences(SCAN_SETTINGS, MODE_PRIVATE).edit()
                            .putLong(KEY_LAST_SCAN_AT, completedAt).apply()
                    }
                    protectionStatusLabel.text = when {
                        result.matches > 0 || result.apkThreats > 0 -> "TEHDİT EŞLEŞMESİ BULUNDU"
                        overallPartial -> "KISMİ TARAMA TAMAMLANDI"
                        else -> "SON TARAMA TAMAMLANDI"
                    }
                    protectionStatusSub.text = if (overallPartial) {
                        "Kısmi tarama · Son başarılı tarama kaydı korunuyor · Bilinen hash eşleşmesi: " + result.matches
                    } else {
                        "Son kontrol: " + formatLastScan(completedAt) +
                            " · Bilinen hash eşleşmesi: " + result.matches
                    }
                }
            }
        }
    }

    private fun updateProgress(p: DeviceScanProgress) {
        if (!isScanning) return
        when (p.stage) {
            DeviceScanStage.COUNTING -> {
                progressBar.isIndeterminate = false
                status.text = "Hızlı tarama hazırlanıyor…"
                progressDetails.text = "Öncelikli klasörler sıralanıyor."
            }
            DeviceScanStage.SCANNING -> {
                progressBar.isIndeterminate = true
                val mbRead = p.bytesDone / (1024L * 1024L)
                val mbFound = p.totalBytes / (1024L * 1024L)
                val speed = p.bytesPerSecond / (1024L * 1024L)
                status.text = if (activeScanMode == DeviceScanMode.DEEP) "Derin tarama · ${p.filesDone} dosya" else "Hızlı tarama · ${p.filesDone} dosya"
                progressDetails.text = "${mbRead} MB içerik okundu · ${p.filesPerSecond} dosya/sn\nCPU: ${p.cpuPercentTotal}% toplam (${p.cpuPercentOneCore}% tek çekirdek) · RAM PSS: ${p.memoryPssMb} MB (%${p.memoryPercentRam} toplam RAM) · ${speed} MB/sn · ${p.workerCount} işçi · ${p.hashBufferMb} MB/işçi · RAM tavanı %${p.memoryBudgetPercent}\nKeşfedilen: ${mbFound} MB · ${formatDuration(p.elapsedMillis)}"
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
        startDownloadProtectionNow()
    }

    private fun startDownloadProtectionNow() {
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
            val known = ThreatHashStore.load(filesDir)
            val threatMatch = digest in known
            val yaraResult = if (YaraNativeEngine.initialize(applicationContext)) {
                YaraNativeEngine.scanFile(applicationContext, temp)
            } else {
                YaraScanResult(emptyList(), YaraNativeEngine.status())
            }
            val actionableYaraMatches = yaraResult.matches.filterNot {
                it.severity.equals("test", ignoreCase = true)
            }
            var entries = 0
            var manifest = false
            var dex = false
            ZipFile(temp).use { zip ->
                val e = zip.entries()
                while (e.hasMoreElements() && entries < 20_000) {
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
                appendLine("APK incelemesi")
                appendLine("Dosya: $fileName")
                appendLine("SHA-256: $digest")
                appendLine("Yerel tehdit listesi: ${if (threatMatch) "EŞLEŞME VAR" else "eşleşme yok"}")
                appendLine("ZIP girdisi: $entries")
                appendLine("AndroidManifest: $manifest")
                appendLine("DEX: $dex")
                appendLine("Paket: ${packageInfo?.packageName ?: "okunamadı"}")
                appendLine("Sürüm: ${packageInfo?.versionName ?: "bilinmiyor"}")
                appendLine("İmzalayan sertifika SHA-256: ${signerFingerprint ?: "okunamadı"}")
                appendLine("İncelemeye değer hassas izin: ${sensitive.size}")
                sensitive.forEach { appendLine(" - $it") }
                appendLine("YARA-X motoru: ${if (yaraResult.error == null) "etkin" else "sorun: " + yaraResult.error}")
                appendLine("YARA-X inceleme eşleşmesi: ${actionableYaraMatches.size}")
                actionableYaraMatches.forEach { match ->
                    appendLine(" - ${match.ruleName} (seviye: ${match.severity})" +
                        (match.sourceName?.let { " · içerik: $it" } ?: ""))
                }
                appendLine("Not: YARA eşleşmeleri ve hassas izinler inceleme sinyalidir; tek başına kötü amaçlılık kanıtı değildir. Eşleşme bulunmaması güvenlik garantisi vermez.")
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
            .setTitle("Bilinen tehdit eşleşmesi")
            .setMessage(
                "Seçilen APK'nın SHA-256 değeri çevrimiçi/yerel tehdit listesinde bulundu. " +
                    "Dosyayı uygulamanın özel karantina alanına kopyalamak ve ardından orijinali silmeyi denemek ister misin? " +
                    "Yanlış pozitif olasılığı nedeniyle işlem yalnızca onayından sonra yapılır.\n\nSHA-256: ${result.hash}"
            )
            .setNegativeButton("Şimdilik bırak", null)
            .setPositiveButton("Karantinaya taşı") { _, _ ->
                details.text = "Dosya özel karantinaya alınıyor…"
                executor.execute {
                    val message = try {
                        quarantineSelectedApk(uri, result)
                    } catch (e: Exception) {
                        "Karantinaya alma başarısız: ${e.message ?: e.javaClass.simpleName}"
                    }
                    runOnUiThread { if (!isFinishing && !isDestroyed) details.text = message }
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

        val originalDeleted = try {
            if (DocumentsContract.isDocumentUri(this, uri)) {
                DocumentsContract.deleteDocument(contentResolver, uri)
            } else {
                false
            }
        } catch (_: Exception) {
            false
        }
        return if (originalDeleted) {
            "Dosya özel karantinaya taşındı. Orijinal dosya silindi. Karantina kopyası: ${target.name}"
        } else {
            "Dosyanın doğrulanmış kopyası özel karantinaya alındı; ancak Android dosya sağlayıcısı orijinali silmeye izin vermedi. Orijinal dosya ayrıca duruyor. Karantina kopyası: ${target.name}"
        }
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
        private const val MAX_APK = 200L * 1024L * 1024L
    }
}
