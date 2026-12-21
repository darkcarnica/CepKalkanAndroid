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
 * Çeri Bilge cloud retrieval screen.
 *
 * The debug/staging variant additionally uses a fine-grained, read-only HF token
 * for the private staging Space. Both credentials are encrypted with Android Keystore.
 * Release builds target production and do not request a Hugging Face token.
 */
class CeriRagActivity : Activity() {
    private val ioExecutor = Executors.newSingleThreadExecutor()
    @Volatile private var activeConnection: HttpURLConnection? = null

    private lateinit var questionInput: EditText
    private lateinit var searchButton: Button
    private lateinit var healthButton: Button
    private lateinit var apiKeyButton: Button
    private var spaceTokenButton: Button? = null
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

        val scroll = ScrollView(this).apply { isFillViewport = true }
        val page = LinearLayout(this).apply {
            orientation = LinearLayout.VERTICAL
            setPadding(dp(18), dp(22), dp(18), dp(28))
            setBackgroundColor(pageBackground)
        }
        scroll.addView(page)

        page.addView(TextView(this).apply {
            text = "ÇERİ BİLGİ TABANI"
            textSize = 22f
            setTextColor(white)
            typeface = Typeface.DEFAULT_BOLD
        })
        page.addView(TextView(this).apply {
            text = if (CeriCloudConfig.USE_EXTRACTIVE_ANSWER) {
                "Bilge kaynakları bulur ve kaynak cümlelerinden dayanakları gösterilen kısa bir yanıt özeti oluşturur. Serbest sohbet veya otomatik zararlı yazılım kararı üretmez."
            } else {
                "Bilge bulut servisi güvenlik bilgi kaynaklarını bulur ve sıralar. Sohbet veya otomatik zararlı yazılım kararı üretmez."
            }
            textSize = 13f
            setTextColor(muted)
            setPadding(0, dp(7), 0, dp(12))
        })

        val connectionCard = card(panelColor, accent).apply {
            setPadding(dp(14), dp(12), dp(14), dp(12))
        }
        connectionCard.addView(TextView(this).apply {
            text = if (CeriCloudConfig.PRIVATE_SPACE_REQUIRES_HF_AUTH) {
                "ÖZEL STAGING TEST ORTAMI"
            } else {
                "GÜVENLİ BULUT BAĞLANTISI"
            }
            textSize = 11f
            typeface = Typeface.DEFAULT_BOLD
            setTextColor(accent)
        })
        connectionCard.addView(TextView(this).apply {
            text = CeriCloudConfig.BASE_URL +
                if (CeriCloudConfig.PRIVATE_SPACE_REQUIRES_HF_AUTH) {
                    "\nYalnızca izole staging ortamı · HF erişim tokenı ve API anahtarı gerekir."
                } else {
                    "\nHTTPS · API anahtarı Android Keystore ile şifrelenir."
                }
            textSize = 12f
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
        page.addView(apiKeyButton, LinearLayout.LayoutParams(-1, dp(44)))
        page.addView(space(7))

        if (CeriCloudConfig.PRIVATE_SPACE_REQUIRES_HF_AUTH) {
            spaceTokenButton = styledButton(
                text = "ÖZEL STAGING ERİŞİM TOKENINI AYARLA",
                backgroundColor = Color.rgb(67, 57, 93),
                textColor = white
            ) { showPrivateSpaceTokenDialog() }
            page.addView(spaceTokenButton, LinearLayout.LayoutParams(-1, dp(44)))
            page.addView(space(7))
        }

        healthButton = styledButton(
            text = "BULUT DURUMUNU KONTROL ET",
            backgroundColor = Color.rgb(35, 57, 79),
            textColor = white
        ) { checkCloudHealth() }
        page.addView(healthButton, LinearLayout.LayoutParams(-1, dp(44)))
        page.addView(space(14))

        questionInput = EditText(this).apply {
            hint = "Örn. SMS izni uygulamanın amacıyla ilgisizse ne yapılmalı?"
            setHintTextColor(muted)
            setTextColor(white)
            textSize = 14f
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
            text = if (CeriCloudConfig.USE_EXTRACTIVE_ANSWER) "KAYNAKLI YANIT ÖZETİ OLUŞTUR" else "BİLGİ TABANINDA ARA",
            backgroundColor = accent,
            textColor = Color.rgb(5, 23, 34)
        ) { searchKnowledgeBase() }
        searchButton.typeface = Typeface.DEFAULT_BOLD
        page.addView(searchButton, LinearLayout.LayoutParams(-1, dp(48)))
        page.addView(space(10))

        progress = ProgressBar(this).apply { visibility = View.GONE }
        page.addView(progress, LinearLayout.LayoutParams(dp(30), dp(30)).apply {
            gravity = Gravity.CENTER_HORIZONTAL
        })

        statusText = TextView(this).apply {
            text = credentialStatusText()
            textSize = 12f
            setTextColor(muted)
            setPadding(0, dp(5), 0, dp(12))
        }
        page.addView(statusText)

        val resultsCard = card(panelColor, Color.rgb(54, 76, 102)).apply {
            setPadding(dp(14), dp(14), dp(14), dp(14))
        }
        resultsText = TextView(this).apply {
            text = if (CeriCloudConfig.USE_EXTRACTIVE_ANSWER) "Kaynaklara dayalı yanıt özeti burada görüntülenecek." else "Arama kaynakları burada görüntülenecek."
            textSize = 13f
            setTextColor(white)
            setTextIsSelectable(true)
            setLineSpacing(dp(3).toFloat(), 1f)
        }
        resultsCard.addView(resultsText)
        page.addView(resultsCard)
        page.addView(space(12))

        page.addView(TextView(this).apply {
            text = if (CeriCloudConfig.USE_EXTRACTIVE_ANSWER) {
                "Yanıt özeti yalnızca getirilen kaynak cümlelerinden oluşturulur. Bu bir serbest metin üretim modeli değildir; benzerlik puanı tek başına güvenlik kararı değildir."
            } else {
                "İlk arama sırasında bulut sunucusu Bilge modelini yükleyebilir. Benzerlik puanı tek başına güvenlik kararı değildir."
            }
            textSize = 11f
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
                if (CeriCloudConfig.PRIVATE_SPACE_REQUIRES_HF_AUTH) {
                    "Özel staging Space ayarlarında CERI_API_KEY olarak kaydettiğin staging istemci anahtarını yapıştır. " +
                        "Bu, aşağıdaki ayrı Hugging Face erişim tokenından farklıdır."
                } else {
                    "Üretim Hugging Face Space ayarlarında CERI_API_KEY olarak kaydettiğin URL-safe anahtarı yapıştır. " +
                        "GitHub CERI_CLOUD_TEST_API_KEY değeriyle aynı olmalı. Hugging Face Read tokenını veya HF_TOKEN değerini girme."
                }
            )
            .setView(input)
            .setPositiveButton("Güvenli kaydet") { _, _ ->
                val value = input.text?.toString().orEmpty()
                try {
                    CeriApiKeyStore.save(this, value)
                    statusText.text = credentialStatusText()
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
                    statusText.text = credentialStatusText()
                    Toast.makeText(this, "Kayıtlı API anahtarı silindi.", Toast.LENGTH_SHORT).show()
                } catch (error: Exception) {
                    Toast.makeText(this, "Anahtar silinemedi: ${error.message}", Toast.LENGTH_LONG).show()
                }
            }
            .setNegativeButton("İptal", null)
            .show()
    }

    private fun checkCloudHealth() {
        val privateSpaceToken = if (CeriCloudConfig.PRIVATE_SPACE_REQUIRES_HF_AUTH) {
            CeriPrivateSpaceTokenStore.get(this).also {
                if (it.isNullOrBlank()) showPrivateSpaceTokenDialog()
            }
        } else {
            null
        }
        if (CeriCloudConfig.PRIVATE_SPACE_REQUIRES_HF_AUTH && privateSpaceToken.isNullOrBlank()) return

        setBusy(true, "Bulut Bilge servisi kontrol ediliyor…")
        ioExecutor.execute {
            var connection: HttpURLConnection? = null
            try {
                connection = (URL(CeriCloudConfig.HEALTH_URL).openConnection() as HttpURLConnection).apply {
                    requestMethod = "GET"
                    connectTimeout = CeriCloudConfig.CONNECT_TIMEOUT_MS
                    readTimeout = CeriCloudConfig.HEALTH_READ_TIMEOUT_MS
                    setRequestProperty("Accept", "application/json")
                    if (privateSpaceToken != null) {
                        setRequestProperty(
                            CeriCloudConfig.HF_SPACE_AUTH_HEADER,
                            "Bearer $privateSpaceToken"
                        )
                    }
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
                val loadError = health.optString("load_error_code", "")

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
        val privateSpaceToken = if (CeriCloudConfig.PRIVATE_SPACE_REQUIRES_HF_AUTH) {
            CeriPrivateSpaceTokenStore.get(this).also {
                if (it.isNullOrBlank()) showPrivateSpaceTokenDialog()
            }
        } else {
            null
        }
        if (CeriCloudConfig.PRIVATE_SPACE_REQUIRES_HF_AUTH && privateSpaceToken.isNullOrBlank()) return

        setBusy(true, "Bilge bulut bilgi tabanında aranıyor…")
        resultsText.text = "İlk arama sırasında modelin buluta indirilmesi ve yüklenmesi gerekebilir."

        ioExecutor.execute {
            var connection: HttpURLConnection? = null
            try {
                val endpoint = if (CeriCloudConfig.USE_EXTRACTIVE_ANSWER) {
                    CeriCloudConfig.ANSWER_URL
                } else {
                    CeriCloudConfig.SEARCH_URL
                }
                connection = (URL(endpoint).openConnection() as HttpURLConnection).apply {
                    requestMethod = "POST"
                    connectTimeout = CeriCloudConfig.CONNECT_TIMEOUT_MS
                    readTimeout = CeriCloudConfig.SEARCH_READ_TIMEOUT_MS
                    doOutput = true
                    setRequestProperty("Content-Type", "application/json; charset=utf-8")
                    setRequestProperty("Accept", "application/json")
                    setRequestProperty(CeriCloudConfig.API_KEY_HEADER, apiKey)
                    if (privateSpaceToken != null) {
                        setRequestProperty(
                            CeriCloudConfig.HF_SPACE_AUTH_HEADER,
                            "Bearer $privateSpaceToken"
                        )
                    }
                }
                activeConnection = connection

                val payload = JSONObject()
                    .put("query", query)
                    .put("top_k", if (CeriCloudConfig.USE_EXTRACTIVE_ANSWER) 7 else 3)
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
                val answerStatus = response.optString("answer_status", "")
                val answerText = response.optString("answer_text", "")
                val answerNotice = response.optString("answer_notice", "")
                val answerEvidenceCount = response.optJSONArray("answer_evidence")?.length() ?: 0
                val output = StringBuilder()

                if (CeriCloudConfig.USE_EXTRACTIVE_ANSWER && answerText.isNotBlank()) {
                    output.append(answerText.trim())
                    if (answerNotice.isNotBlank() && answerNotice != "null") {
                        output.append("\n\nBİLGİ: ").append(answerNotice)
                    }
                } else if (matches.length() == 0) {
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

                if (!CeriCloudConfig.USE_EXTRACTIVE_ANSWER &&
                    notice.isNotBlank() && notice != "null"
                ) {
                    output.append("BİLGİ: ").append(notice)
                }

                runOnUiThread {
                    if (!isFinishing && !isDestroyed) {
                        statusText.text = if (CeriCloudConfig.USE_EXTRACTIVE_ANSWER) {
                            when (answerStatus) {
                                "grounded" -> "Kaynaklı özet hazır · $answerEvidenceCount kanıt cümlesi · ${matches.length()} kaynak parçası."
                                "abstained" -> "Yeterli kaynak bulunamadı; tahmin yürütülmedi."
                                "insufficient_sentence_support" -> "Kaynak bulundu ancak doğrudan destekli yanıt çıkarılamadı."
                                else -> "Kaynaklı yanıt isteği tamamlandı · ${matches.length()} kaynak parçası."
                            }
                        } else {
                            "Bulut araması tamamlandı · ${matches.length()} kaynak parçası bulundu."
                        }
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
        spaceTokenButton?.isEnabled = !busy
    }

    private fun credentialStatusText(): String {
        if (CeriCloudConfig.PRIVATE_SPACE_REQUIRES_HF_AUTH &&
            CeriPrivateSpaceTokenStore.get(this).isNullOrBlank()
        ) {
            return "Özel staging Space için salt okunur Hugging Face erişim tokenı gerekli."
        }
        return if (CeriApiKeyStore.get(this).isNullOrBlank()) {
            "Bulut API anahtarını bir kez ayarlayın. Anahtar APK içinde bulunmaz."
        } else if (CeriCloudConfig.PRIVATE_SPACE_REQUIRES_HF_AUTH) {
            "Staging erişim tokenı ve API anahtarı bu uygulamada güvenli biçimde kayıtlı."
        } else {
            "Bulut API anahtarı bu cihazda güvenli biçimde kayıtlı."
        }
    }

    private fun showPrivateSpaceTokenDialog() {
        val input = EditText(this).apply {
            hint = "Fine-grained Hugging Face tokenı (hf_...)"
            inputType = InputType.TYPE_CLASS_TEXT or InputType.TYPE_TEXT_VARIATION_PASSWORD
            isSingleLine = true
            setPadding(dp(12), dp(10), dp(12), dp(10))
        }

        AlertDialog.Builder(this)
            .setTitle("Özel Staging Space Erişimi")
            .setMessage(
                "Yalnızca DarkCarnica/cepkalkanceri-staging deposuna salt okunur erişim veren Fine-grained tokenı kullan. " +
                    "repo.write yetkili Git tokenını, gated model tokenını veya OAuth oturumunu kullanma. " +
                    "Token Android Keystore ile şifrelenir; APK'ya veya günlüklere yazılmaz."
            )
            .setView(input)
            .setPositiveButton("Güvenli kaydet") { _, _ ->
                try {
                    CeriPrivateSpaceTokenStore.save(this, input.text?.toString().orEmpty())
                    statusText.text = credentialStatusText()
                    Toast.makeText(this, "Staging erişim tokenı güvenli biçimde kaydedildi.", Toast.LENGTH_SHORT).show()
                } catch (error: Exception) {
                    Toast.makeText(
                        this,
                        error.message ?: "Staging erişim tokenı kaydedilemedi.",
                        Toast.LENGTH_LONG
                    ).show()
                }
            }
            .setNeutralButton("Kayıtlı tokenı sil") { _, _ ->
                try {
                    CeriPrivateSpaceTokenStore.clear(this)
                    statusText.text = credentialStatusText()
                    Toast.makeText(this, "Staging erişim tokenı silindi.", Toast.LENGTH_SHORT).show()
                } catch (error: Exception) {
                    Toast.makeText(this, "Staging tokenı silinemedi: ${error.message}", Toast.LENGTH_LONG).show()
                }
            }
            .setNegativeButton("İptal", null)
            .show()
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
        textSize = 12f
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
