package com.example.cepkalkan

import android.app.Activity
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
 * Debug-only UI for querying the user's local Bilge RAG service.
 *
 * The endpoint is intentionally loopback-only. Connect a test device over USB
 * and use: adb reverse tcp:8765 tcp:8765
 * The release manifest keeps cleartext traffic disabled.
 */
class CeriRagActivity : Activity() {
    private val ioExecutor = Executors.newSingleThreadExecutor()
    @Volatile private var activeConnection: HttpURLConnection? = null

    private lateinit var questionInput: EditText
    private lateinit var searchButton: Button
    private lateinit var progress: ProgressBar
    private lateinit var statusText: TextView
    private lateinit var resultsText: TextView

    override fun onCreate(savedInstanceState: Bundle?) {
        super.onCreate(savedInstanceState)

        val isDebuggable =
            (applicationInfo.flags and android.content.pm.ApplicationInfo.FLAG_DEBUGGABLE) != 0
        if (!isDebuggable) {
            Toast.makeText(this, "Bu bağlantı yalnızca test sürümünde kullanılabilir.", Toast.LENGTH_LONG).show()
            finish()
            return
        }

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
            text = "Bilge-Embedding-1B ile yerel güvenlik belgelerinde anlamsal arama."
            textSize = 13f
            setTextColor(muted)
            setPadding(0, dp(7), 0, dp(12))
        })

        val connectionCard = card(panelColor, accent).apply {
            setPadding(dp(14), dp(12), dp(14), dp(12))
        }
        connectionCard.addView(TextView(this).apply {
            text = "TEST BAĞLANTISI"
            textSize = 11f
            typeface = Typeface.DEFAULT_BOLD
            setTextColor(accent)
        })
        connectionCard.addView(TextView(this).apply {
            text = "http://127.0.0.1:8765\nUSB bağlantısı ve adb reverse gerekir."
            textSize = 12f
            setTextColor(white)
            setPadding(0, dp(6), 0, 0)
        })
        page.addView(connectionCard)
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

        searchButton = Button(this).apply {
            text = "BİLGİ TABANINDA ARA"
            isAllCaps = false
            textSize = 13f
            setTextColor(Color.rgb(5, 23, 34))
            typeface = Typeface.DEFAULT_BOLD
            background = rounded(accent, 13)
            setOnClickListener { searchKnowledgeBase() }
        }
        page.addView(searchButton, LinearLayout.LayoutParams(-1, dp(48)))
        page.addView(space(10))

        progress = ProgressBar(this).apply { visibility = View.GONE }
        page.addView(progress, LinearLayout.LayoutParams(dp(30), dp(30)).apply {
            gravity = Gravity.CENTER_HORIZONTAL
        })

        statusText = TextView(this).apply {
            text = "Yerel RAG sunucusu bekleniyor. Bilgisayarda API çalışır durumda olmalı."
            textSize = 12f
            setTextColor(muted)
            setPadding(0, dp(5), 0, dp(12))
        }
        page.addView(statusText)

        val resultsCard = card(panelColor, Color.rgb(54, 76, 102)).apply {
            setPadding(dp(14), dp(14), dp(14), dp(14))
        }
        resultsText = TextView(this).apply {
            text = "Arama sonuçları burada görüntülenecek."
            textSize = 13f
            setTextColor(white)
            setTextIsSelectable(true)
            setLineSpacing(dp(3).toFloat(), 1f)
        }
        resultsCard.addView(resultsText)
        page.addView(resultsCard)
        page.addView(space(12))

        page.addView(TextView(this).apply {
            text = "Bu ekran yalnızca bilgi tabanındaki ilgili metinleri bulur. Benzerlik puanı zararlılık kararı değildir ve bu sürüm kendi başına cevap üreten bir dil modeli içermez."
            textSize = 11f
            setTextColor(muted)
        })

        setContentView(scroll)
    }

    private fun searchKnowledgeBase() {
        val query = questionInput.text?.toString()?.trim().orEmpty()
        if (query.length < 3) {
            questionInput.error = "En az 3 karakter gir."
            return
        }

        searchButton.isEnabled = false
        progress.visibility = View.VISIBLE
        statusText.text = "Bilgi tabanında aranıyor…"
        resultsText.text = ""

        ioExecutor.execute {
            var connection: HttpURLConnection? = null
            try {
                connection = (URL(SEARCH_URL).openConnection() as HttpURLConnection).apply {
                    requestMethod = "POST"
                    connectTimeout = 7000
                    readTimeout = 180000
                    doOutput = true
                    setRequestProperty("Content-Type", "application/json; charset=utf-8")
                    setRequestProperty("Accept", "application/json")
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
                    throw IllegalStateException("RAG API HTTP $responseCode: ${responseBody.take(400)}")
                }

                val response = JSONObject(responseBody)
                val matches = response.optJSONArray("results")
                    ?: throw IllegalStateException("API yanıtında results alanı bulunamadı.")

                val output = StringBuilder()
                if (matches.length() == 0) {
                    output.append("Bu soruyla eşleşen bir belge parçası bulunamadı.")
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
                        output.append(content.take(MAX_CONTENT_CHARS))
                        if (content.length > MAX_CONTENT_CHARS) output.append("…")
                        output.append("\n\n")
                    }
                }

                runOnUiThread {
                    if (!isFinishing && !isDestroyed) {
                        statusText.text = "Arama tamamlandı · ${matches.length()} kaynak parçası bulundu."
                        resultsText.text = output.toString()
                    }
                }
            } catch (error: Exception) {
                val message = when (error) {
                    is java.net.ConnectException,
                    is java.net.NoRouteToHostException -> "Bilgisayardaki RAG API'ye ulaşılamadı. API açık mı ve adb reverse tcp:8765 tcp:8765 komutu uygulandı mı?"
                    else -> error.message ?: error.javaClass.simpleName
                }
                runOnUiThread {
                    if (!isFinishing && !isDestroyed) {
                        statusText.text = "Bağlantı veya arama hatası"
                        resultsText.text = message
                    }
                }
            } finally {
                activeConnection = null
                connection?.disconnect()
                runOnUiThread {
                    if (!isFinishing && !isDestroyed) {
                        progress.visibility = View.GONE
                        searchButton.isEnabled = true
                    }
                }
            }
        }
    }

    override fun onDestroy() {
        activeConnection?.disconnect()
        ioExecutor.shutdownNow()
        super.onDestroy()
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

    companion object {
        private const val SEARCH_URL = "http://127.0.0.1:8765/search"
        private const val MAX_CONTENT_CHARS = 1800
    }
}
