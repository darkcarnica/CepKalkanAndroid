package com.example.cepkalkan

import android.app.Activity
import android.app.AlertDialog
import android.graphics.Color
import android.graphics.Typeface
import android.graphics.drawable.GradientDrawable
import android.os.Bundle
import android.text.InputType
import android.view.Gravity
import android.view.View
import android.widget.FrameLayout
import android.widget.Button
import android.widget.EditText
import android.widget.LinearLayout
import android.widget.ProgressBar
import android.widget.ScrollView
import android.widget.TextView
import android.widget.Toast
import org.json.JSONObject
import java.net.HttpURLConnection
import java.net.URL
import java.util.Locale
import java.util.concurrent.Executors

/**
 * Production screen for the Çeri Bilge cloud retrieval API.
 *
 * The user provisions their own API key once. It is encrypted with an AES-GCM
 * key held by Android Keystore. No shared credential is embedded in the APK.
 * This screen retrieves source passages only; it is not a chat interface.
 */
class CeriRagActivity : Activity() {
    private val ioExecutor = Executors.newSingleThreadExecutor()
    @Volatile private var activeConnection: HttpURLConnection? = null

    private lateinit var questionInput: EditText
    private lateinit var searchButton: Button
    private lateinit var healthButton: Button
    private lateinit var apiKeyButton: Button
    private lateinit var progress: ProgressBar
    private lateinit var statusText: TextView
    private lateinit var resultsText: TextView

    override fun onCreate(savedInstanceState: Bundle?) {
        super.onCreate(savedInstanceState)
        buildScreen()
    }

    private fun buildScreen() {
        val pageBackground = Color.rgb(10, 16, 29)
        val panelColor = Color.rgb(20, 30, 48)
        val accent = Color.rgb(42, 190, 255)
        val muted = Color.rgb(155, 172, 194)
        val white = Color.rgb(239, 246, 255)

        val contentWidthDp = CeriResponsiveLayout.contentWidthDp(
            resources.configuration.screenWidthDp,
            preferredSideInsetDp = 14
        )
        val page = LinearLayout(this).apply {
            orientation = LinearLayout.VERTICAL
            setPadding(dp(14), dp(22), dp(14), dp(28))
            setBackgroundColor(pageBackground)
        }
        val centeredPage = LinearLayout(this).apply {
            orientation = LinearLayout.VERTICAL
            gravity = Gravity.CENTER_HORIZONTAL
            addView(page, LinearLayout.LayoutParams(dp(contentWidthDp), -2))
        }
        val scroll = ScrollView(this).apply {
            isFillViewport = true
            addView(centeredPage, FrameLayout.LayoutParams(-1, -2))
        }

        page.addView(TextView(this).apply {
            text = "ÇERİ BİLGİ TABANI"
            textSize = 22f
            setTextColor(white)
            typeface = Typeface.DEFAULT_BOLD
        })
        page.addView(TextView(this).apply {
            text = "Bilge bulut servisi güvenlik bilgi kaynaklarını bulur ve sıralar. Sohbet veya otomatik zararlı yazılım kararı üretmez."
            textSize = 14f
            setTextColor(muted)
            setPadding(0, dp(7), 0, dp(12))
        })

        val connectionCard = card(panelColor, accent).apply {
            setPadding(dp(14), dp(12), dp(14), dp(12))
        }
        connectionCard.addView(TextView(this).apply {
            text = "GÜVENLİ BULUT BAĞLANTISI"
            textSize = 13f
            typeface = Typeface.DEFAULT_BOLD
            setTextColor(accent)
        })
        connectionCard.addView(TextView(this).apply {
            text = CeriCloudConfig.BASE_URL +
                "\nHTTPS · API anahtarı Android Keystore ile şifrelenir."
            textSize = 13f
            setTextColor(white)
            setPadding(0, dp(6), 0, 0)
        })
        page.addView(connectionCard)
        page.addView(space(10))

        apiKeyButton = styledButton(
            text = "BULUT API ANAHTARINI AYARLA",
            backgroundColor = Color.rgb(48, 76, 105),
            textColor = white
        ) { showApiKeyDialog() }
        page.addView(apiKeyButton, LinearLayout.LayoutParams(-1, -2))
        page.addView(space(7))

        healthButton = styledButton(
            text = "BULUT DURUMUNU KONTROL ET",
            backgroundColor = Color.rgb(35, 57, 79),
            textColor = white
        ) { checkCloudHealth() }
        page.addView(healthButton, LinearLayout.LayoutParams(-1, -2))
        page.addView(space(14))

        questionInput = EditText(this).apply {
            hint = "Örn. SMS izni uygulamanın amacıyla ilgisizse ne yapılmalı?"
            setHintTextColor(muted)
            setTextColor(white)
            textSize = 15f
            inputType = InputType.TYPE_CLASS_TEXT or
                InputType.TYPE_TEXT_FLAG_MULTI_LINE or
                InputType.TYPE_TEXT_FLAG_CAP_SENTENCES
            minLines = 2
            maxLines = 5
            gravity = Gravity.TOP or Gravity.START
            setPadding(dp(13), dp(12), dp(13), dp(12))
            background = rounded(panelColor, 14, Color.rgb(54, 76, 102))
        }
        page.addView(questionInput, LinearLayout.LayoutParams(-1, -2))
        page.addView(space(10))

        searchButton = styledButton(
            text = "BİLGİ TABANINDA ARA",
            backgroundColor = accent,
            textColor = Color.rgb(5, 23, 34)
        ) { searchKnowledgeBase() }
        searchButton.typeface = Typeface.DEFAULT_BOLD
        page.addView(searchButton, LinearLayout.LayoutParams(-1, -2))
        page.addView(space(10))

        progress = ProgressBar(this).apply { visibility = View.GONE }
        page.addView(progress, LinearLayout.LayoutParams(dp(30), dp(30)).apply {
            gravity = Gravity.CENTER_HORIZONTAL
        })

        statusText = TextView(this).apply {
            text = if (CeriApiKeyStore.get(this@CeriRagActivity).isNullOrBlank()) {
                "Bulut API anahtarını bir kez ayarlayın. Anahtar APK içinde bulunmaz."
            } else {
                "Bulut API anahtarı bu cihazda güvenli biçimde kayıtlı."
            }
            textSize = 13f
            setTextColor(muted)
            setPadding(0, dp(5), 0, dp(12))
        }
        page.addView(statusText)

        val resultsCard = card(panelColor, Color.rgb(54, 76, 102)).apply {
            setPadding(dp(14), dp(14), dp(14), dp(14))
        }
        resultsText = TextView(this).apply {
            text = "Arama kaynakları burada görüntülenecek."
            textSize = 14f
            setTextColor(white)
            setTextIsSelectable(true)
            setLineSpacing(dp(3).toFloat(), 1f)
        }
        resultsCard.addView(resultsText)
        page.addView(resultsCard)
        page.addView(space(12))

        page.addView(TextView(this).apply {
            text = "İlk arama sırasında bulut sunucusu Bilge modelini yükleyebilir. Benzerlik puanı tek başına güvenlik kararı değildir."
            textSize = 13f
            setTextColor(muted)
        })

        setContentView(scroll)
    }

    private fun showApiKeyDialog() {
        val input = EditText(this).apply {
            hint = "CERI_API_KEY değerini yapıştır"
            inputType = InputType.TYPE_CLASS_TEXT or InputType.TYPE_TEXT_VARIATION_PASSWORD
            isSingleLine = true
            setPadding(dp(12), dp(10), dp(12), dp(10))
        }

        AlertDialog.Builder(this)
            .setTitle("Çeri Bulut API Anahtarı")
            .setMessage(
                "Hugging Face Space ayarlarında CERI_API_KEY olarak kaydettiğin aynı URL-safe anahtarı yapıştır. " +
                    "GitHub CERI_CLOUD_TEST_API_KEY değeriyle aynı olmalı. Hugging Face Read tokenını veya HF_TOKEN değerini girme."
            )
            .setView(input)
            .setPositiveButton("Güvenli kaydet") { _, _ ->
                val value = input.text?.toString().orEmpty()
                try {
                    CeriApiKeyStore.save(this, value)
                    statusText.text = "API anahtarı Android Keystore ile şifrelenerek bu cihaza kaydedildi."
                    Toast.makeText(this, "Bulut API anahtarı kaydedildi.", Toast.LENGTH_SHORT).show()
                } catch (error: Exception) {
                    Toast.makeText(
                        this,
                        error.message ?: "API anahtarı kaydedilemedi.",
                        Toast.LENGTH_LONG
                    ).show()
                }
            }
            .setNeutralButton("Kayıtlı anahtarı sil") { _, _ ->
                try {
                    CeriApiKeyStore.clear(this)
                    statusText.text = "Bulut API anahtarı bu cihazdan silindi."
                    Toast.makeText(this, "Kayıtlı API anahtarı silindi.", Toast.LENGTH_SHORT).show()
                } catch (error: Exception) {
                    Toast.makeText(this, "Anahtar silinemedi: ${error.message}", Toast.LENGTH_LONG).show()
                }
            }
            .setNegativeButton("İptal", null)
            .show()
    }

    private fun checkCloudHealth() {
        setBusy(true, "Bulut Bilge servisi kontrol ediliyor…")
        ioExecutor.execute {
            var connection: HttpURLConnection? = null
            try {
                connection = (URL(CeriCloudConfig.HEALTH_URL).openConnection() as HttpURLConnection).apply {
                    requestMethod = "GET"
                    connectTimeout = CeriCloudConfig.CONNECT_TIMEOUT_MS
                    readTimeout = CeriCloudConfig.HEALTH_READ_TIMEOUT_MS
                    setRequestProperty("Accept", "application/json")
                }
                activeConnection = connection

                val code = connection.responseCode
                val stream = if (code in 200..299) connection.inputStream else connection.errorStream
                val body = stream?.bufferedReader(Charsets.UTF_8)?.use { it.readText() }.orEmpty()
                if (code !in 200..299) {
                    throw IllegalStateException("Bulut API HTTP $code: ${body.take(400)}")
                }

                val health = JSONObject(body)
                val modelLoaded = health.optBoolean("model_loaded", false)
                val chunks = health.optInt("indexed_chunks", 0)
                val files = health.optInt("knowledge_files", 0)
                val status = health.optString("status", "unknown")
                val loadError = health.optString("load_error", "")

                val message = buildString {
                    appendLine("Bulut servis: ÇALIŞIYOR")
                    appendLine("Servis durumu: $status")
                    appendLine("Bilge modeli: ${if (modelLoaded) "YÜKLENDİ" else "İLK ARAMAYI BEKLİYOR"}")
                    appendLine("Bilgi parçaları: $chunks")
                    appendLine("Ek belgeler: $files")
                    if (loadError.isNotBlank() && loadError != "null") {
                        appendLine()
                        appendLine("Model yükleme hatası: $loadError")
                    }
                }

                runOnUiThread {
                    if (!isFinishing && !isDestroyed) {
                        statusText.text = if (modelLoaded) {
                            "Bulut Bilge hazır; $chunks bilgi parçası yüklendi."
                        } else {
                            "Bulut API çalışıyor; model ilk aramada yüklenir."
                        }
                        resultsText.text = message
                    }
                }
            } catch (error: Exception) {
                val message = error.message ?: error.javaClass.simpleName
                runOnUiThread {
                    if (!isFinishing && !isDestroyed) {
                        statusText.text = "Bulut servisine erişilemedi."
                        resultsText.text = message
                    }
                }
            } finally {
                activeConnection = null
                connection?.disconnect()
                runOnUiThread {
                    if (!isFinishing && !isDestroyed) setBusy(false)
                }
            }
        }
    }

    private fun searchKnowledgeBase() {
        val query = questionInput.text?.toString()?.trim().orEmpty()
        if (query.length < 3) {
            questionInput.error = "En az 3 karakter gir."
            return
        }

        val apiKey = CeriApiKeyStore.get(this)
        if (apiKey.isNullOrBlank()) {
            showApiKeyDialog()
            return
        }

        setBusy(true, "Bilge bulut bilgi tabanında aranıyor…")
        resultsText.text = "İlk arama sırasında modelin buluta indirilmesi ve yüklenmesi gerekebilir."

        ioExecutor.execute {
            var connection: HttpURLConnection? = null
            try {
                connection = (URL(CeriCloudConfig.SEARCH_URL).openConnection() as HttpURLConnection).apply {
                    requestMethod = "POST"
                    connectTimeout = CeriCloudConfig.CONNECT_TIMEOUT_MS
                    readTimeout = CeriCloudConfig.SEARCH_READ_TIMEOUT_MS
                    doOutput = true
                    setRequestProperty("Content-Type", "application/json; charset=utf-8")
                    setRequestProperty("Accept", "application/json")
                    setRequestProperty(CeriCloudConfig.API_KEY_HEADER, apiKey)
                }
                activeConnection = connection

                val payload = JSONObject()
                    .put("query", query)
                    .put("top_k", 3)
                    .toString()
                    .toByteArray(Charsets.UTF_8)

                connection.outputStream.use { it.write(payload) }

                val responseCode = connection.responseCode
                val stream = if (responseCode in 200..299) connection.inputStream else connection.errorStream
                val responseBody = stream?.bufferedReader(Charsets.UTF_8)?.use { it.readText() }.orEmpty()
                if (responseCode !in 200..299) {
                    val detail = when (responseCode) {
                        401 -> "Bulut API anahtarı reddedildi. API anahtarını yeniden girin."
                        503 -> "Bulut API şu anda hazır değil veya Bilge yüklemesi başarısız. Ayrıntı: ${responseBody.take(300)}"
                        else -> "Bulut RAG API HTTP $responseCode: ${responseBody.take(400)}"
                    }
                    throw IllegalStateException(detail)
                }

                val response = JSONObject(responseBody)
                val matches = response.optJSONArray("results")
                    ?: throw IllegalStateException("API yanıtında results alanı bulunamadı.")
                val notice = response.optString("notice", "")
                val output = StringBuilder()

                if (matches.length() == 0) {
                    output.append("Bu soruyla eşleşen yeterli belge parçası bulunamadı.")
                } else {
                    for (index in 0 until matches.length()) {
                        val item = matches.getJSONObject(index)
                        val source = item.optString("source", "Kaynağı bilinmiyor")
                        val part = item.optInt("part", 0)
                        val score = item.optDouble("similarity", 0.0)
                        val content = item.optString("content", "")
                        output.append("KAYNAK ${index + 1}\n")
                        output.append("Belge: ").append(source)
                            .append("  |  Parça: ").append(part).append('\n')
                        output.append(
                            "Anlamsal benzerlik: " +
                                String.format(Locale.US, "%.4f", score)
                        ).append("\n\n")
                        output.append(content.take(CeriCloudConfig.MAX_CONTENT_CHARS))
                        if (content.length > CeriCloudConfig.MAX_CONTENT_CHARS) output.append("…")
                        output.append("\n\n")
                    }
                }

                if (notice.isNotBlank() && notice != "null") {
                    output.append("BİLGİ: ").append(notice)
                }

                runOnUiThread {
                    if (!isFinishing && !isDestroyed) {
                        statusText.text = "Bulut araması tamamlandı · ${matches.length()} kaynak parçası bulundu."
                        resultsText.text = output.toString()
                    }
                }
            } catch (error: Exception) {
                val message = error.message ?: error.javaClass.simpleName
                runOnUiThread {
                    if (!isFinishing && !isDestroyed) {
                        statusText.text = "Bulut bağlantısı veya arama hatası"
                        resultsText.text = message
                    }
                }
            } finally {
                activeConnection = null
                connection?.disconnect()
                runOnUiThread {
                    if (!isFinishing && !isDestroyed) setBusy(false)
                }
            }
        }
    }

    private fun setBusy(busy: Boolean, status: String? = null) {
        if (status != null) statusText.text = status
        progress.visibility = if (busy) View.VISIBLE else View.GONE
        searchButton.isEnabled = !busy
        healthButton.isEnabled = !busy
        apiKeyButton.isEnabled = !busy
    }

    override fun onDestroy() {
        activeConnection?.disconnect()
        ioExecutor.shutdownNow()
        super.onDestroy()
    }

    private fun styledButton(
        text: String,
        backgroundColor: Int,
        textColor: Int,
        onClick: () -> Unit
    ): Button = Button(this).apply {
        this.text = text
        isAllCaps = false
        textSize = 14f
        minHeight = dp(44)
        minimumHeight = dp(44)
        setPadding(dp(10), dp(7), dp(10), dp(7))
        setTextColor(textColor)
        background = rounded(backgroundColor, 13)
        setOnClickListener { onClick() }
    }

    private fun card(color: Int, stroke: Int): LinearLayout =
        LinearLayout(this).apply {
            orientation = LinearLayout.VERTICAL
            background = rounded(color, 16, stroke)
        }

    private fun rounded(color: Int, radius: Int, stroke: Int? = null): GradientDrawable =
        GradientDrawable().apply {
            setColor(color)
            cornerRadius = dp(radius).toFloat()
            stroke?.let { setStroke(dp(1), it) }
        }

    private fun space(height: Int): View = View(this).apply {
        layoutParams = LinearLayout.LayoutParams(1, dp(height))
    }

    private fun dp(value: Int): Int =
        (value * resources.displayMetrics.density).toInt()
}
