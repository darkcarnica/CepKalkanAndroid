package com.example.cepkalkan

/**
 * Build-type-specific HTTPS endpoints for Çeri's Bilge retrieval API.
 * Debug targets the isolated private staging Space; release targets production.
 */
internal object CeriCloudConfig {
    val BASE_URL: String = BuildConfig.CERI_BASE_URL
    val HEALTH_URL: String = "${BASE_URL}/health"
    val SEARCH_URL: String = "${BASE_URL}/search"
    val ANSWER_URL: String = "${BASE_URL}/answer"
    val USE_EXTRACTIVE_ANSWER: Boolean = BuildConfig.CERI_USE_EXTRACTIVE_ANSWER
    const val API_KEY_HEADER = "X-Ceri-Api-Key"
    const val HF_SPACE_AUTH_HEADER = "X-HF-Authorization"

    val PRIVATE_SPACE_REQUIRES_HF_AUTH: Boolean = BuildConfig.CERI_PRIVATE_SPACE

    const val CONNECT_TIMEOUT_MS = 30_000
    const val HEALTH_READ_TIMEOUT_MS = 120_000
    // The first cloud search can cold-load the 1.3B embedding model.
    const val SEARCH_READ_TIMEOUT_MS = 600_000
    const val MAX_CONTENT_CHARS = 1_800

    private val API_KEY_PATTERN = Regex("^[A-Za-z0-9_-]{20,512}$")
    private val HF_SPACE_TOKEN_PATTERN = Regex("^hf_[A-Za-z0-9_-]{20,512}$")

    fun isValidApiKey(value: String): Boolean =
        API_KEY_PATTERN.matches(value.trim())

    fun isValidPrivateSpaceToken(value: String): Boolean =
        HF_SPACE_TOKEN_PATTERN.matches(value.trim())
}
