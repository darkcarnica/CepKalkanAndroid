package com.example.cepkalkan

import android.Manifest
import android.app.Activity
import android.app.AlertDialog
import android.content.Intent
import android.content.pm.PackageManager
import android.net.Uri
import android.os.Build
import android.os.Bundle
import android.view.ViewGroup
import android.widget.Button
import android.widget.LinearLayout
import android.widget.ScrollView
import android.widget.TextView
import android.widget.Toast
import androidx.work.ExistingPeriodicWorkPolicy
import androidx.work.PeriodicWorkRequestBuilder
import androidx.work.WorkManager
import androidx.work.workDataOf
import java.io.ByteArrayOutputStream
import java.io.File
import java.io.FileOutputStream
import java.security.MessageDigest
import java.util.concurrent.Executors
import java.util.concurrent.TimeUnit
import java.util.zip.ZipFile

class MainActivity : Activity() {
    private val executor = Executors.newSingleThreadExecutor()
    private lateinit var output: TextView
    private lateinit var status: TextView
    private var selectedTree: Uri? = null
    private var pendingMonitorStart = false

    override fun onCreate(savedInstanceState: Bundle?) {
        super.onCreate(savedInstanceState)
        selectedTree = getSharedPreferences(PREFS, MODE_PRIVATE).getString(KEY_TREE_URI, null)?.let(Uri::parse)
        val root = LinearLayout(this).apply {
            orientation = LinearLayout.VERTICAL
            setPadding(24, 28, 24, 16)
        }
        root.addView(TextView(this).apply { text = "🛡 CepKalkan 0.2.1"; textSize = 26f })
        status = TextView(this).apply {
            text = if (selectedTree == null) "Henüz klasör seçilmedi" else "Klasör seçimi kayıtlı"
            setPadding(0, 12, 0, 12)
        }
        root.addView(status)
        addButton(root, "Klasör seç ve tara") { chooseFolder() }
        addButton(root, "APK seç ve incele") { chooseApk() }
        addButton(root, "SHA-256 listesi içe aktar") { chooseHashList() }
        addButton(root, "Arka plan taramasını aç") { startMonitor() }
        addButton(root, "Arka plan taramasını kapat") {
            WorkManager.getInstance(this).cancelUniqueWork(MONITOR)
            status.text = "Arka plan taraması kapalı"
            append("Arka plan taraması kapatıldı.")
        }
        addButton(root, "Karantina dosyaları") { showQuarantine() }
        addButton(root, "Korumanın sınırları") {
            AlertDialog.Builder(this).setTitle("Koruma sınırları")
                .setMessage("Yalnızca sizin seçtiğiniz klasörler taranır. SHA-256 listesi boş başlar. Bu uygulama profesyonel antivirüs, gerçek zamanlı sistem koruması veya YARA motoru değildir. APK analizi statik ve sınırlıdır.")
                .setPositiveButton("Tamam", null).show()
        }
        output = TextView(this).apply { text = "Başlamak için bir işlem seçin."; textSize = 14f; setTextIsSelectable(true) }
        root.addView(ScrollView(this).apply { addView(output) },
            LinearLayout.LayoutParams(ViewGroup.LayoutParams.MATCH_PARENT, 0, 1f))
        setContentView(root)
    }

    private fun addButton(parent: LinearLayout, label: String, action: () -> Unit) {
        parent.addView(Button(this).apply { text = label; setOnClickListener { action() } },
            LinearLayout.LayoutParams(ViewGroup.LayoutParams.MATCH_PARENT, ViewGroup.LayoutParams.WRAP_CONTENT))
    }

    private fun chooseFolder() {
        startActivityForResult(Intent(Intent.ACTION_OPEN_DOCUMENT_TREE), REQ_TREE)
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

    @Deprecated("Activity result compatibility")
    override fun onActivityResult(requestCode: Int, resultCode: Int, data: Intent?) {
        super.onActivityResult(requestCode, resultCode, data)
        if (resultCode != RESULT_OK || data?.data == null) return
        val uri = data.data!!
        when (requestCode) {
            REQ_TREE -> {
                try {
                    contentResolver.takePersistableUriPermission(uri, Intent.FLAG_GRANT_READ_URI_PERMISSION)
                } catch (_: Exception) {
                    Toast.makeText(this, "Klasör izni kalıcı kaydedilemedi.", Toast.LENGTH_LONG).show()
                }
                selectedTree = uri
                getSharedPreferences(PREFS, MODE_PRIVATE).edit().putString(KEY_TREE_URI, uri.toString()).apply()
                scanFolder(uri)
            }
            REQ_APK -> executor.execute { runOnUiThread { append(inspectApk(uri)) } }
            REQ_HASH -> executor.execute {
                val result = try {
                    val text = contentResolver.openInputStream(uri)!!.use { readBounded(it, 1_048_576) }
                    "Tehdit listesi güncellendi: ${ThreatHashStore.replace(filesDir, text)} kayıt."
                } catch (e: Exception) { "Liste içe aktarılamadı: ${e.message}" }
                runOnUiThread { append(result) }
            }
        }
    }

    private fun scanFolder(uri: Uri) {
        status.text = "Klasör taranıyor…"
        executor.execute {
            val report = try { SafFolderScanner.scan(contentResolver, uri, ThreatHashStore.load(filesDir)).toReport() }
            catch (e: Exception) { "Tarama hatası: ${e.message}" }
            runOnUiThread { append(report); status.text = "Son tarama tamamlandı" }
        }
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

    private fun startMonitor() {
        val tree = selectedTree
        if (tree == null) { Toast.makeText(this, "Önce klasör seçin.", Toast.LENGTH_LONG).show(); return }
        if (Build.VERSION.SDK_INT >= 33 && checkSelfPermission(Manifest.permission.POST_NOTIFICATIONS) != PackageManager.PERMISSION_GRANTED) {
            pendingMonitorStart = true
            requestPermissions(arrayOf(Manifest.permission.POST_NOTIFICATIONS), REQ_NOTIFICATIONS)
        } else enqueueMonitor(tree)
    }

    override fun onRequestPermissionsResult(requestCode: Int, permissions: Array<out String>, grantResults: IntArray) {
        super.onRequestPermissionsResult(requestCode, permissions, grantResults)
        if (requestCode == REQ_NOTIFICATIONS && pendingMonitorStart) {
            pendingMonitorStart = false
            if (grantResults.firstOrNull() == PackageManager.PERMISSION_GRANTED) selectedTree?.let { enqueueMonitor(it) }
            else Toast.makeText(this, "Bildirim izni olmadan arka plan uyarısı açılamaz.", Toast.LENGTH_LONG).show()
        }
    }

    private fun enqueueMonitor(uri: Uri) {
        val request = PeriodicWorkRequestBuilder<FolderScanWorker>(15, TimeUnit.MINUTES)
            .setInputData(workDataOf(FolderScanWorker.KEY_TREE_URI to uri.toString())).build()
        WorkManager.getInstance(this).enqueueUniquePeriodicWork(MONITOR, ExistingPeriodicWorkPolicy.REPLACE, request)
        status.text = "Arka plan taraması açık (Android zamanlamasına bağlı)"
        append("Yalnızca seçilen klasör periyodik taranır.")
    }

    private fun showQuarantine() {
        val dir = File(filesDir, "quarantine")
        val files = dir.listFiles()?.filter { it.isFile } ?: emptyList()
        if (files.isEmpty()) { append("Karantina boş."); return }
        AlertDialog.Builder(this).setTitle("Karantina")
            .setItems(files.map { "${it.name} (${it.length()} bayt)" }.toTypedArray()) { _, i ->
                AlertDialog.Builder(this).setMessage("Bu kopyayı silmek istiyor musunuz?")
                    .setNegativeButton("Vazgeç", null).setPositiveButton("Sil") { _, _ ->
                        append(if (files[i].delete()) "Karantina kopyası silindi." else "Silinemedi.")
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

    private fun append(message: String) { output.append("\n\n$message") }

    override fun onDestroy() { executor.shutdownNow(); super.onDestroy() }

    companion object {
        private const val PREFS = "cepkalkan"
        private const val KEY_TREE_URI = "tree_uri"
        private const val MONITOR = "cepkalkan_periodic_scan"
        private const val REQ_TREE = 101
        private const val REQ_APK = 102
        private const val REQ_HASH = 103
        private const val REQ_NOTIFICATIONS = 104
        private const val MAX_APK = 200L * 1024L * 1024L
    }
}
