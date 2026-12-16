package com.example.cepkalkan

import android.content.Context
import java.io.DataInputStream
import java.io.DataOutputStream
import java.io.File
import java.io.FileInputStream
import java.io.FileOutputStream
import kotlin.math.sqrt

/**
 * Bilge embedding-based command intent matcher.
 *
 * Bilge is never asked to generate text or arbitrary actions. It can only choose
 * from this fixed allow-list. The caller must still confirm model-inferred tasks.
 */
internal class BilgeTaskClassifier(
    context: Context,
    private val nativeHandle: Long
) {
    private val cacheFile = File(context.filesDir, "bilge_task_intents_q4km_v1.bin")
    private val prototypes: List<Prototype> = loadCachedPrototypes() ?: buildPrototypes().also(::savePrototypes)

    private data class Prototype(val intent: CeriTaskIntent, val vector: FloatArray)

    fun classify(command: String): CeriTaskResolution? {
        val normalizedFallback = CeriTaskIntentRouter.resolve(command)
        if (normalizedFallback.intent != CeriTaskIntent.UNKNOWN) return normalizedFallback

        // A limited-scope request must never be widened to a whole-device scan.
        val lowered = command.lowercase()
        if (listOf("indirilen", "download", "sadece", "yalnizca", "yalnızca").all { token ->
                token !in lowered
            }.not() && (lowered.contains("indirilen") || lowered.contains("download"))) {
            return null
        }

        val query = BilgeEmbeddingNative.nativeEmbed(nativeHandle, SIMILARITY_PREFIX + command.trim())
        if (query.size != EMBEDDING_SIZE || prototypes.isEmpty()) return null

        val ranked = prototypes.map { it.intent to dot(query, it.vector) }.sortedByDescending { it.second }
        val best = ranked.firstOrNull() ?: return null
        val second = ranked.getOrNull(1)?.second ?: -1f

        // Conservative first-release threshold: ambiguous commands do nothing.
        if (best.second < MIN_SIMILARITY || best.second - second < MIN_MARGIN) return null

        val url = URL_PATTERN.find(command)?.value?.trimEnd('.', ',', ';', ')', ']', '}', '!')
        return CeriTaskResolution(best.first, url)
    }

    private fun buildPrototypes(): List<Prototype> {
        val output = mutableListOf<Prototype>()
        for ((intent, phrases) in EXAMPLES) {
            val vectors = phrases.map { phrase ->
                BilgeEmbeddingNative.nativeEmbed(nativeHandle, SIMILARITY_PREFIX + phrase)
                    .takeIf { it.size == EMBEDDING_SIZE }
                    ?: throw IllegalStateException("Bilge görev örneği vektöre dönüştürülemedi: $intent")
            }
            val average = FloatArray(EMBEDDING_SIZE)
            vectors.forEach { vector ->
                for (i in vector.indices) average[i] += vector[i] / vectors.size
            }
            normalize(average)
            output += Prototype(intent, average)
        }
        return output
    }

    private fun loadCachedPrototypes(): List<Prototype>? = runCatching {
        if (!cacheFile.isFile) return null
        DataInputStream(FileInputStream(cacheFile)).use { input ->
            if (input.readUTF() != CACHE_VERSION) return null
            val count = input.readInt()
            if (count != EXAMPLES.size) return null
            val loaded = ArrayList<Prototype>(count)
            repeat(count) {
                val intent = CeriTaskIntent.valueOf(input.readUTF())
                val size = input.readInt()
                if (size != EMBEDDING_SIZE) return null
                val values = FloatArray(size) { input.readFloat() }
                loaded += Prototype(intent, values)
            }
            loaded
        }
    }.getOrNull()

    private fun savePrototypes(values: List<Prototype>) {
        val temp = File(cacheFile.parentFile, cacheFile.name + ".tmp")
        DataOutputStream(FileOutputStream(temp)).use { output ->
            output.writeUTF(CACHE_VERSION)
            output.writeInt(values.size)
            values.forEach { item ->
                output.writeUTF(item.intent.name)
                output.writeInt(item.vector.size)
                item.vector.forEach(output::writeFloat)
            }
            output.flush()
        }
        if (cacheFile.exists()) cacheFile.delete()
        temp.renameTo(cacheFile)
    }

    private fun normalize(values: FloatArray) {
        val norm = sqrt(values.sumOf { it.toDouble() * it })
        if (norm > 0.0) for (i in values.indices) values[i] = (values[i] / norm).toFloat()
    }

    private fun dot(a: FloatArray, b: FloatArray): Float {
        var result = 0f
        for (i in a.indices) result += a[i] * b[i]
        return result
    }

    companion object {
        private const val EMBEDDING_SIZE = 2048
        private const val CACHE_VERSION = "bilge-q4km-llamacpp-20261211-v1"
        private const val SIMILARITY_PREFIX =
            "Yönerge: Anlamsal olarak benzer metni getirin\nSorgu: "
        private const val MIN_SIMILARITY = 0.72f
        private const val MIN_MARGIN = 0.07f
        private val URL_PATTERN = Regex("""(?i)(https?://[^\\s<>()]+|www\\.[^\\s<>()]+)""")

        private val EXAMPLES: List<Pair<CeriTaskIntent, List<String>>> = listOf(
            CeriTaskIntent.SMART_SCAN to listOf(
                "Telefonumun güvenlik durumunu genel olarak kontrol et",
                "Cihazımda güvenlik taraması çalıştır"
            ),
            CeriTaskIntent.QUICK_SCAN to listOf(
                "Telefonu hızlıca tara",
                "Kısa bir güvenlik taraması yap"
            ),
            CeriTaskIntent.DEEP_SCAN to listOf(
                "Telefondaki erişilebilir dosyaların tamamını ayrıntılı incele",
                "Cihazda kapsamlı ve derin güvenlik taraması yap"
            ),
            CeriTaskIntent.STOP_SCAN to listOf(
                "Çalışan taramayı sonlandır",
                "Güvenlik taraması işlemini iptal et"
            ),
            CeriTaskIntent.CHECK_URL to listOf(
                "Verdiğim web adresinin zararlı olup olmadığını araştır",
                "Bir internet bağlantısını güvenlik tehditleri için kontrol et"
            ),
            CeriTaskIntent.WIFI_AUDIT to listOf(
                "Bağlı olduğum kablosuz ağın güvenlik ayarlarını denetle",
                "Wi-Fi bağlantımda güvenlik riski var mı kontrol et"
            ),
            CeriTaskIntent.APP_AUDIT to listOf(
                "Telefonda yüklü uygulamaların izinlerini ve risklerini incele",
                "Yüklü Android uygulamalarını güvenlik yönünden denetle"
            ),
            CeriTaskIntent.MESSAGE_CHECK to listOf(
                "Bu kısa mesajın dolandırıcılık veya kimlik avı içerip içermediğini incele",
                "Gelen SMS mesajının güvenli olup olmadığını kontrol et"
            ),
            CeriTaskIntent.ENABLE_DOWNLOAD_PROTECTION to listOf(
                "İndirilen dosyalar için koruma izlemeyi etkinleştir",
                "Dosya indirme güvenliği denetimini çalıştır"
            ),
            CeriTaskIntent.DISABLE_DOWNLOAD_PROTECTION to listOf(
                "İndirilen dosya izleme korumasını kapat",
                "Dosya izleme hizmetini durdur"
            ),
            CeriTaskIntent.ENABLE_DNS_PROTECTION to listOf(
                "Zararlı alan adlarını engelleyen DNS korumasını aç",
                "DNS filtre korumasını etkin hale getir"
            ),
            CeriTaskIntent.DISABLE_DNS_PROTECTION to listOf(
                "DNS filtrelemeyi ve alan adı korumasını kapat",
                "DNS koruma hizmetini durdur"
            ),
            CeriTaskIntent.UPDATE_THREAT_DATABASE to listOf(
                "Güncel zararlı yazılım ve tehdit listelerini indir",
                "Çeri güvenlik imzalarını ve tehdit veritabanını yenile"
            ),
            CeriTaskIntent.SELECT_APK to listOf(
                "Bir Android APK kurulum paketini analiz etmek istiyorum",
                "Seçtiğim APK dosyasının güvenli olup olmadığını incele"
            ),
            CeriTaskIntent.OPEN_QUARANTINE to listOf(
                "Karantinaya alınmış şüpheli dosyaları göster",
                "İzole edilmiş dosyaların listesini aç"
            )
        )
    }
}
