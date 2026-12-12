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
import android.os.Build
import android.os.Bundle
import android.os.Environment
import android.provider.Settings
import android.view.Gravity
import android.view.View
import android.view.ViewGroup
import android.widget.Button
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
import java.util.concurrent.Executors
import java.util.concurrent.TimeUnit
import java.util.zip.ZipFile

class MainActivity : Activity() {
    private val executor = Executors.newSingleThreadExecutor()
    private lateinit var status: TextView
    private lateinit var totalValue: TextView
    private lateinit var filesValue: TextView
    private lateinit var matchValue: TextView
    private lateinit var details: TextView
    private lateinit var databaseStatusText: TextView
    private lateinit var scanButton: Button
    private lateinit var cancelButton: Button
    private lateinit var progressBar: ProgressBar
    private lateinit var progressDetails: TextView
    @Volatile private var cancelRequested = false
    private var isScanning = false
    @Volatile private var isThreatUpdateRunning = false

    private val bg = Color.rgb(10, 16, 29)
    private val panel = Color.rgb(20, 30, 48)
    private val mint = Color.rgb(42, 190, 255)
    private val muted = Color.rgb(155, 172, 194)
    private val white = Color.rgb(239, 246, 255)

    override fun onCreate(savedInstanceState: Bundle?) {
        super.onCreate(savedInstanceState)
        buildDashboard()
        scheduleThreatDatabaseUpdates()
        refreshThreatDatabase(force = false)
        if (hasStorageAccess()) {
            scheduleAutomaticScans()
            startScan()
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
        scanButton = Button(this).apply {
            text = "ŞİMDİ TARA  →"
            textSize = 14f
            isAllCaps = false
            setTextColor(bg)
            typeface = Typeface.DEFAULT_BOLD
            background = rounded(mint, 14)
            setOnClickListener { if (hasStorageAccess()) startScan() else showAccessExplanation() }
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
        addAction(page, "APK dosyasını incele", "Seçilen APK için temel statik kontrol") { chooseApk() }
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
                runOnUiThread { details.text = result }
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
            ExistingPeriodicWorkPolicy.UPDATE,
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
        executor.execute {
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
        val request = PeriodicWorkRequestBuilder<FolderScanWorker>(12, TimeUnit.HOURS).build()
        WorkManager.getInstance(this).enqueueUniquePeriodicWork(MONITOR, ExistingPeriodicWorkPolicy.UPDATE, request)
    }

    private fun startScan() {
        if (isScanning) return
        if (!hasStorageAccess()) { showAccessExplanation(); return }
        isScanning = true
        cancelRequested = false
        window.addFlags(android.view.WindowManager.LayoutParams.FLAG_KEEP_SCREEN_ON)
        scanButton.isEnabled = false
        scanButton.text = "TARAMA SÜRÜYOR…"
        cancelButton.visibility = View.VISIBLE
        cancelButton.isEnabled = true
        cancelButton.text = "TARAMAYI DURDUR"
        progressBar.visibility = View.VISIBLE
        progressBar.progress = 0
        progressDetails.text = "Hızlı tarama hazırlanıyor…"
        status.text = "Öncelikli klasörler taranıyor…"
        details.text = "Yüklü uygulama paketleri, çalıştırılabilir dosyalar ve erişilebilir depolama alanı erişilebilir tüm dosyalar bitene veya sen durdurana kadar incelenir."
        executor.execute {
            val result = try {
                DeviceStorageScanner.scan(this, { cancelRequested }) { p ->
                    runOnUiThread { updateProgress(p) }
                }
            } catch (e: Exception) { null }
            runOnUiThread {
                isScanning = false
                window.clearFlags(android.view.WindowManager.LayoutParams.FLAG_KEEP_SCREEN_ON)
                scanButton.isEnabled = true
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
                    } else {
                        "Erişilebilir dosyaların tam içerik kontrolü tamamlandı."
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
                status.text = "Tam tarama sürüyor · ${p.filesDone} dosya"
                progressDetails.text = "${mbRead} MB içerik okundu\nKeşfedilen veri: ${mbFound} MB · Hız: $speed MB/sn · Geçen süre: ${formatDuration(p.elapsedMillis)}"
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

    private fun inspectApk(uri: Uri): String {
        val temp = File(cacheDir, "inspect.apk")
        return try {
            contentResolver.openInputStream(uri)?.use { input -> FileOutputStream(temp).use { copyBounded(input, it, MAX_APK) } }
                ?: error("APK okunamadı")
            val digest = sha256File(temp)
            val known = ThreatHashStore.load(filesDir)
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
            "APK incelemesi\nSHA-256: $digest\nYerel liste: ${if (digest in known) "EŞLEŞME VAR" else "eşleşme yok"}\nZIP girdisi: $entries\nManifest: $manifest\nDEX: $dex\nNot: Bu temel statik kontroldür; güvenli olduğunun kanıtı değildir."
        } catch (e: Exception) { "APK incelenemedi: ${e.message}" }
        finally { temp.delete() }
    }

    private fun showQuarantine() {
        val dir = File(filesDir, "quarantine")
        val files = dir.listFiles()?.filter { it.isFile } ?: emptyList()
        if (files.isEmpty()) {
            AlertDialog.Builder(this).setTitle("Karantina").setMessage("Karantina boş.").setPositiveButton("Tamam", null).show()
            return
        }
        AlertDialog.Builder(this).setTitle("Karantina")
            .setItems(files.map { "${it.name} (${it.length()} bayt)" }.toTypedArray()) { _, i ->
                AlertDialog.Builder(this).setMessage("Bu kopyayı silmek istiyor musunuz?")
                    .setNegativeButton("Vazgeç", null).setPositiveButton("Sil") { _, _ ->
                        details.text = if (files[i].delete()) "Karantina kopyası silindi." else "Silinemedi."
                    }.show()
            }.setNegativeButton("Kapat", null).show()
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
        super.onDestroy()
    }

    companion object {
        private const val MONITOR = "ceri_automatic_scan"
        private const val THREAT_DATABASE_WORK = "ceri_daily_threat_database_update"
        private const val REQ_STORAGE = 201
        private const val REQ_LEGACY_STORAGE = 202
        private const val REQ_APK = 203
        private const val REQ_HASH = 204
        private const val MAX_APK = 200L * 1024L * 1024L
    }
}
