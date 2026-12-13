package com.example.cepkalkan

import android.Manifest
import android.app.Activity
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
import java.util.concurrent.TimeUnit
import java.util.zip.ZipFile

class MainActivity : Activity() {
    private val executor = Executors.newSingleThreadExecutor()
    private val databaseExecutor = Executors.newSingleThreadExecutor()
    private val auditExecutor = Executors.newSingleThreadExecutor()
    private lateinit var status: TextView
    private lateinit var totalValue: TextView
    private lateinit var filesValue: TextView
    private lateinit var matchValue: TextView
    private lateinit var details: TextView
    private lateinit var databaseStatusText: TextView
    private lateinit var scanButton: Button
    private lateinit var scanModeButton: Button
    private var deepScanEnabled = false
    private var activeScanMode = DeviceScanMode.QUICK
    private lateinit var cancelButton: Button
    private lateinit var progressBar: ProgressBar
    private lateinit var progressDetails: TextView
    @Volatile private var cancelRequested = false
    private var isScanning = false
    private var pendingRestoreFile: File? = null
    @Volatile private var isThreatUpdateRunning = false
    private var pendingDownloadProtectionStart = false
    @Volatile private var isAppAuditRunning = false

    private data class ApkInspectionResult(
        val report: String,
        val threatMatch: Boolean,
        val hash: String,
        val fileName: String
    )

    private val bg = Color.rgb(10, 16, 29)
    private val panel = Color.rgb(20, 30, 48)
    private val mint = Color.rgb(42, 190, 255)
    private val muted = Color.rgb(155, 172, 194)
    private val white = Color.rgb(239, 246, 255)

    override fun onCreate(savedInstanceState: Bundle?) {
        super.onCreate(savedInstanceState)
        deepScanEnabled = getSharedPreferences(SCAN_SETTINGS, MODE_PRIVATE).getBoolean(KEY_DEEP_SCAN, false)
        buildDashboard()
        scheduleThreatDatabaseUpdates()
        refreshThreatDatabase(force = false)
        handleSharedUrl(intent)
        if (hasStorageAccess()) {
            scheduleAutomaticScans()
            startScan(DeviceScanMode.QUICK)
        } else {
            showAccessExplanation()
        }
    }

    private fun buildDashboard() {
        val page = LinearLayout(this).apply {
            orientation = LinearLayout.VERTICAL
            setPadding(dp(20), dp(28), dp(20), dp(22))
            setBackgroundColor(bg)
        }
        val scroll = ScrollView(this).apply { isFillViewport = true; addView(page) }

        val heroImage = ImageView(this).apply {
            setImageResource(R.drawable.ceri_hero)
            scaleType = ImageView.ScaleType.FIT_CENTER
            adjustViewBounds = true
            contentDescription = "Çeri savaşçısı ve yanında boz kurt"
        }
        page.addView(heroImage, LinearLayout.LayoutParams(-1, -2))
        page.addView(space(12))
        page.addView(label("CİHAZIN GÜVENDE KALSIN", 22f, white, true))
        page.addView(space(7))
        page.addView(label("Çeri, dahili depolamayı ve bağlı SD kartları otomatik kontrol eder.", 13f, muted, false))
        page.addView(space(18))

        val scanPanel = card()
        scanPanel.setPadding(dp(18), dp(18), dp(18), dp(18))
        scanPanel.addView(label("HIZLI KORUMA", 11f, mint, true))
        scanPanel.addView(space(10))
        status = label("Depolama erişimi kontrol ediliyor…", 16f, white, true)
        scanPanel.addView(status)
        scanPanel.addView(space(12))
        progressBar = ProgressBar(this, null, android.R.attr.progressBarStyleHorizontal).apply {
            max = 100
            progress = 0
            progressTintList = android.content.res.ColorStateList.valueOf(mint)
            progressBackgroundTintList = android.content.res.ColorStateList.valueOf(0xFF35445A.toInt())
            visibility = View.GONE
        }
        scanPanel.addView(progressBar, LinearLayout.LayoutParams(-1, dp(8)))
        scanPanel.addView(space(7))
        progressDetails = label("Tarama henüz başlamadı.", 11f, muted, false)
        scanPanel.addView(progressDetails)
        scanPanel.addView(space(12))
        scanModeButton = Button(this).apply {
            textSize = 12f
            isAllCaps = false
            setTextColor(white)
            background = rounded(Color.rgb(40, 54, 76), 14, Color.rgb(75, 101, 132))
            setOnClickListener {
                if (!isScanning) {
                    deepScanEnabled = !deepScanEnabled
                    getSharedPreferences(SCAN_SETTINGS, MODE_PRIVATE)
                        .edit().putBoolean(KEY_DEEP_SCAN, deepScanEnabled).apply()
                    updateScanModeButton()
                    details.text = if (deepScanEnabled) {
                        "Derin tarama seçildi. Erişilebilir tüm dosyaların içeriği SHA-256 ile okunacak; depolama boyutuna bağlı olarak uzun sürebilir."
                    } else {
                        "Hızlı tarama seçildi. Tüm dosyalar listelenir; uygulama paketleri, çalıştırılabilirler, arşivler ve belgeler tam içerik kontrolünden geçer."
                    }
                }
            }
        }
        scanPanel.addView(scanModeButton, LinearLayout.LayoutParams(-1, dp(44)))
        scanPanel.addView(space(8))
        updateScanModeButton()
        scanButton = Button(this).apply {
            text = "ŞİMDİ TARA  →"
            textSize = 14f
            isAllCaps = false
            setTextColor(bg)
            typeface = Typeface.DEFAULT_BOLD
            background = rounded(mint, 14)
            setOnClickListener { if (hasStorageAccess()) startScan(if (deepScanEnabled) DeviceScanMode.DEEP else DeviceScanMode.QUICK) else showAccessExplanation() }
        }
        scanPanel.addView(scanButton, LinearLayout.LayoutParams(-1, dp(52)))
        cancelButton = Button(this).apply {
            text = "TARAMAYI DURDUR"
            textSize = 13f
            isAllCaps = false
            setTextColor(white)
            background = rounded(Color.rgb(150, 55, 70), 14)
            visibility = View.GONE
            setOnClickListener {
                cancelRequested = true
                text = "DURDURMA İSTEĞİ GÖNDERİLDİ…"
                isEnabled = false
                status.text = "Tarama güvenli şekilde durduruluyor…"
            }
        }
        scanPanel.addView(space(8))
        scanPanel.addView(cancelButton, LinearLayout.LayoutParams(-1, dp(46)))
        page.addView(scanPanel)

        page.addView(space(14))
        val stats = LinearLayout(this).apply { orientation = LinearLayout.HORIZONTAL }
        val c1 = metricCard("OKUNAN VERİ", "0 MB")
        val c2 = metricCard("DOSYA", "0")
        stats.addView(c1, LinearLayout.LayoutParams(0, dp(100), 1f))
        stats.addView(spaceView(10))
        stats.addView(c2, LinearLayout.LayoutParams(0, dp(100), 1f))
        page.addView(stats)
        page.addView(space(10))
        val threat = card()
        threat.setPadding(dp(16), dp(14), dp(16), dp(14))
        threat.addView(label("TEHDİT LİSTESİ EŞLEŞMESİ", 10f, muted, true))
        matchValue = label("0", 27f, mint, true)
        threat.addView(space(5))
        threat.addView(matchValue)
        page.addView(threat)
        page.addView(space(8))
        databaseStatusText = label(ThreatHashStore.describe(filesDir), 11f, muted, false)
        page.addView(databaseStatusText)

        page.addView(space(18))
        page.addView(label("ARAÇLAR", 11f, muted, true))
        page.addView(space(8))
        addAction(page, "Çevrimiçi tehdit verisini güncelle", "Güncel SHA-256 imzalarını güvenli bağlantıyla indir") { refreshThreatDatabase(force = true) }
        addAction(page, "Yüklü uygulamaları denetle", "Riskli izin birleşimleri, uygulama imzaları ve paket ayarlarını incele") { runInstalledAppAudit() }
        addAction(page, "YARA-X kurallarını içe aktar", "Özel .yar dosyalarını cihazda doğrula ve ekle") { chooseYaraRules() }
        addAction(page, "YARA-X motorunu test et", "Zararsız test işaretiyle motorun çalıştığını doğrula") { runYaraSelfTest() }
        addAction(page, "Bağlantıyı kontrol et", "Yerel URL analizi ve Google Web Risk sorgusu") { promptUrlCheck() }
        addAction(page, "Web Risk API anahtarını ayarla", "Anahtarı Android Keystore ile şifreli sakla") { promptWebRiskKey() }
        addAction(page, "Wi-Fi güvenlik kontrolü", "Bağlı ağın şifreleme ve bağlantı durumunu incele") { inspectWifiSecurity() }
        addAction(page, "Mesaj dolandırıcılık uyarıları", "Mesaj bildirimlerini yerel analiz etmek için izin ver") { requestMessageFraudAccess() }
        addAction(page, "Yerel DNS korumasını aç / kapat", "İçe aktardığın alan adlarını DNS üzerinden engelle") { toggleLocalDnsFilter() }
        addAction(page, "İndirilenler klasörünü izle", "Yeni APK ve arşivleri arka planda kontrol et") { toggleDownloadProtection() }
        addAction(page, "Alan adı engel listesi içe aktar", "Hosts / domain metin dosyasını yükle") { chooseDomainList() }
        addAction(page, "APK dosyasını incele", "Seçilen APK için statik güvenlik kontrolü") { chooseApk() }
        addAction(page, "SHA-256 tehdit listesi", "Ek bir yerel imza listesini içe aktar") { chooseHashList() }
        addAction(page, "Karantina", "Uygulamanın ayırdığı dosya kopyalarını yönet") { showQuarantine() }
        addAction(page, "Otomatik taramayı durdur", "Arka plan taramasını kapat") {
            WorkManager.getInstance(this).cancelUniqueWork(MONITOR)
            status.text = "Otomatik tarama durduruldu"
            Toast.makeText(this, "Arka plan taraması durduruldu.", Toast.LENGTH_SHORT).show()
        }
        page.addView(space(18))
        page.addView(label("SONUÇ VE AYRINTILAR", 11f, muted, true))
        page.addView(space(8))
        val resultCard = card()
        resultCard.setPadding(dp(15), dp(14), dp(15), dp(14))
        details = label("İlk cihaz taraması başlatılmaya hazır.", 13f, white, false)
        details.setTextIsSelectable(true)
        resultCard.addView(details)
        page.addView(resultCard)
        page.addView(space(18))
        page.addView(label("Çeri, Android'in erişime açtığı ortak depolama alanındaki dosyaları ve erişilebilir yüklü uygulama paketlerini süre sınırı olmadan inceler. Android'in koruduğu özel uygulama verileri kapsam dışıdır.", 11f, muted, false))
        setContentView(scroll)
        totalValue = (c1.getChildAt(2) as TextView)
        filesValue = (c2.getChildAt(2) as TextView)
    }

    private fun metricCard(title: String, initial: String): LinearLayout {
        val box = card()
        box.setPadding(dp(14), dp(13), dp(14), dp(13))
        box.addView(label(title, 10f, muted, true))
        box.addView(space(8))
        box.addView(label(initial, 23f, white, true))
        return box
    }

    private fun addAction(parent: LinearLayout, title: String, subtitle: String, action: () -> Unit) {
        val row = card().apply {
            orientation = LinearLayout.VERTICAL
            setPadding(dp(15), dp(13), dp(15), dp(13))
            isClickable = true
            isFocusable = true
            setOnClickListener { action() }
        }
        row.addView(label(title, 14f, white, true))
        row.addView(space(4))
        row.addView(label(subtitle, 11f, muted, false))
        parent.addView(row, LinearLayout.LayoutParams(-1, -2).apply { bottomMargin = dp(8) })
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
            scheduleAutomaticScans()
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
                scheduleAutomaticScans()
                startScan()
            } else {
                status.text = "Depolama erişimi verilmedi"
                Toast.makeText(this, "Otomatik tarama için depolama erişimi gerekiyor.", Toast.LENGTH_LONG).show()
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
                    databaseStatusText.text = ThreatHashStore.describe(filesDir)
                    details.text = result
                }
            }
        }
    }

    override fun onRequestPermissionsResult(requestCode: Int, permissions: Array<out String>, grantResults: IntArray) {
        super.onRequestPermissionsResult(requestCode, permissions, grantResults)
        if (requestCode == REQ_NOTIFICATIONS && pendingDownloadProtectionStart) {
            pendingDownloadProtectionStart = false
            if (grantResults.firstOrNull() == PackageManager.PERMISSION_GRANTED) {
                startDownloadProtectionNow()
            } else {
                details.text = "Bildirim izni verilmedi; indirme izleyicisi başlatılmadı."
            }
            return
        }
        if (requestCode == REQ_LEGACY_STORAGE && grantResults.firstOrNull() == PackageManager.PERMISSION_GRANTED) {
            scheduleAutomaticScans()
            startScan()
        } else if (requestCode == REQ_LEGACY_STORAGE) {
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
        if (!force && !ThreatHashStore.shouldRefreshOnline(filesDir)) {
            databaseStatusText.text = ThreatHashStore.describe(filesDir)
            return
        }
        if (isThreatUpdateRunning) {
            if (force) details.text = "Tehdit veri tabanı güncellemesi zaten sürüyor."
            return
        }
        isThreatUpdateRunning = true
        details.text = "Çevrimiçi tehdit veri tabanı kontrol ediliyor…"
        databaseExecutor.execute {
            val result = try {
                ThreatFeedUpdater.update(applicationContext).message
            } catch (e: Exception) {
                "Tehdit verisi güncellenemedi: ${e.message ?: e.javaClass.simpleName}. Önceki veri tabanı korundu."
            }
            runOnUiThread {
                isThreatUpdateRunning = false
                if (!isFinishing && !isDestroyed) {
                    databaseStatusText.text = ThreatHashStore.describe(filesDir)
                    details.text = result
                }
            }
        }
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
        scanModeButton.text = if (deepScanEnabled) "MANUEL TARAMA MODU: DERİN · TÜM DOSYALAR" else "MANUEL TARAMA MODU: HIZLI · ÖNERİLEN"
    }

    private fun startScan(mode: DeviceScanMode = if (deepScanEnabled) DeviceScanMode.DEEP else DeviceScanMode.QUICK) {
        if (isScanning) return
        if (!hasStorageAccess()) { showAccessExplanation(); return }
        isScanning = true
        activeScanMode = mode
        cancelRequested = false
        window.addFlags(android.view.WindowManager.LayoutParams.FLAG_KEEP_SCREEN_ON)
        scanButton.isEnabled = false
        scanModeButton.isEnabled = false
        scanButton.text = if (mode == DeviceScanMode.DEEP) "DERİN TARAMA SÜRÜYOR…" else "HIZLI TARAMA SÜRÜYOR…"
        cancelButton.visibility = View.VISIBLE
        cancelButton.isEnabled = true
        cancelButton.text = "TARAMAYI DURDUR"
        progressBar.visibility = View.VISIBLE
        progressBar.progress = 0
        progressDetails.text = if (mode == DeviceScanMode.DEEP) "Derin tarama hazırlanıyor…" else "Hızlı tarama hazırlanıyor…"
        status.text = if (mode == DeviceScanMode.DEEP) "Derin tarama başlatılıyor…" else "Hızlı tarama başlatılıyor…"
        details.text = if (mode == DeviceScanMode.DEEP) "Erişilebilir tüm dosyaların içeriği SHA-256 ile okunacak." else "Tüm dosyalar listelenecek; uygulama paketleri, çalıştırılabilir dosyalar, arşivler ve belgeler tam içerik kontrolünden geçecek."
        executor.execute {
            val result = try {
                DeviceStorageScanner.scan(this, { cancelRequested }, mode) { p ->
                    runOnUiThread { updateProgress(p) }
                }
            } catch (e: Exception) { null }
            runOnUiThread {
                isScanning = false
                window.clearFlags(android.view.WindowManager.LayoutParams.FLAG_KEEP_SCREEN_ON)
                scanButton.isEnabled = true
                scanModeButton.isEnabled = true
                scanButton.text = "YENİDEN TARA  →"
                cancelButton.visibility = View.GONE
                cancelButton.isEnabled = true
                if (result == null) {
                    status.text = "Tarama tamamlanamadı"
                    progressDetails.text = "Tarama sırasında beklenmeyen bir hata oluştu."
                    details.text = "Tarama sırasında beklenmeyen bir hata oluştu."
                } else {
                    status.text = when {
                        result.cancelled -> "Tarama durduruldu"
                        result.storageInventoryComplete -> "Depolama taraması tamamlandı"
                        else -> "Tarama kısmi tamamlandı"
                    }
                    progressBar.progress = if (result.isPartial) {
                        0
                    } else 100
                    progressDetails.text = if (result.isPartial) {
                        "Bazı klasörler Android tarafından kısıtlanmış veya okunamamış olabilir. Ayrıntılar raporda."
                    } else if (result.mode == DeviceScanMode.QUICK) {
                        "Hızlı tarama tamamlandı. Kapsam ve atlanan dosya sayısı sonuç raporunda."
                    } else {
                        "Derin tarama tamamlandı; erişilebilir dosyaların tam içerik kontrolü bitti."
                    }
                    totalValue.text = "${result.contentBytesRead / (1024L * 1024L)} MB"
                    filesValue.text = result.filesSeen.toString()
                    matchValue.text = result.matches.toString()
                    details.text = result.report()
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
            val warnings = UrlSafety.warnings(url)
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
        val text = source.getStringExtra(Intent.EXTRA_TEXT).orEmpty()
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

    private fun requestMessageFraudAccess() {
        if (NotificationAccessStatus.enabled(this)) {
            details.text = "Mesaj dolandırıcılık bildirimi denetimi etkin. Önizlemeler cihazda incelenir; içerik saklanmaz veya gönderilmez."
            return
        }
        AlertDialog.Builder(this)
            .setTitle("Bildirim erişimi gerekli")
            .setMessage("Çeri yalnızca mesaj benzeri bildirim önizlemelerini cihaz üzerinde analiz eder. Mesaj metni kaydedilmez ve sunucuya gönderilmez. SMS veritabanını doğrudan okumaz veya mesajları engellemez. İzni Android ayarlarından istediğin zaman kapatabilirsin.")
            .setNegativeButton("İptal", null)
            .setPositiveButton("Android ayarlarını aç") { _, _ ->
                startActivity(Intent(Settings.ACTION_NOTIFICATION_LISTENER_SETTINGS))
            }
            .show()
    }

    private fun toggleDownloadProtection() {
        if (DownloadProtectionService.isRunning(this)) {
            startService(Intent(this, DownloadProtectionService::class.java).setAction(DownloadProtectionService.ACTION_STOP))
            details.text = "Çeri indirme klasörü izlemeyi durduruyor."
            return
        }
        if (!hasStorageAccess()) {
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
        details.text = "Çeri indirilenler koruması başlatılıyor. Kapsam: erişilebilir ortak Download klasörleri ve alt klasörleri. Bu, tüm uygulamalar için sistem çapında on-access koruma değildir."
    }

    private fun toggleLocalDnsFilter() {
        if (LocalDnsFilterVpnService.isRunning(this)) {
            startService(Intent(this, LocalDnsFilterVpnService::class.java).setAction(LocalDnsFilterVpnService.ACTION_STOP))
            details.text = "Çeri DNS koruması durduruluyor."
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

            val flags = PackageManager.GET_PERMISSIONS or
                if (Build.VERSION.SDK_INT >= 28) PackageManager.GET_SIGNING_CERTIFICATES else 0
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
            val signerFingerprint = if (Build.VERSION.SDK_INT >= 28) {
                packageInfo?.signingInfo?.apkContentsSigners?.firstOrNull()?.toByteArray()?.let { cert ->
                    MessageDigest.getInstance("SHA-256").digest(cert)
                        .joinToString("") { "%02X".format(it) }
                }
            } else null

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
                appendLine("Not: Hassas izinler kötü amaçlılık kanıtı değildir. Bu inceleme tam davranış analizi veya YARA taraması değildir.")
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
                                    databaseStatusText.text = ThreatHashStore.describe(filesDir)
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

    override fun onDestroy() {
        cancelRequested = true
        window.clearFlags(android.view.WindowManager.LayoutParams.FLAG_KEEP_SCREEN_ON)
        executor.shutdownNow()
        databaseExecutor.shutdownNow()
        auditExecutor.shutdownNow()
        super.onDestroy()
    }

    companion object {
        private const val SCAN_SETTINGS = "ceri_scan_settings"
        private const val KEY_DEEP_SCAN = "deep_scan_enabled"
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
