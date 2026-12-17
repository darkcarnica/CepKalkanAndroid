package com.example.cepkalkan

/**
 * Fixed HTTPS endpoints for the Çeri Bilge cloud retrieval service.
 * No API credential is compiled into the application.
 */
internal object CeriCloudConfig {
    const val BASE_URL = "https://darkcarnica-cepkalkanceri.hf.space"
    const val HEALTH_URL = "$BASE_URL/health"
    const val SEARCH_URL = "$BASE_URL/search"
    const val API_KEY_HEADER = "X-Ceri-Api-Key"

    const val CONNECT_TIMEOUT_MS = 30_000
    const val HEALTH_READ_TIMEOUT_MS = 120_000
    // The first cloud search can cold-load the 1.3B embedding model.
    const val SEARCH_READ_TIMEOUT_MS = 600_000
    const val MAX_CONTENT_CHARS = 1_800

    fun isValidApiKey(value: String): Boolean {
        val normalized = value.trim()
        return normalized.length in 20..512 &&
            normalized.none { it.isWhitespace() }
    }
}
