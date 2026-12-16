package com.example.cepkalkan

/**
 * Native CPU-only embedding runtime for the optional Bilge task classifier.
 * No generation/chat API is exposed.
 */
internal object BilgeEmbeddingNative {
    init {
        System.loadLibrary("cepkalkan_bilge")
    }

    external fun nativeLoadModel(modelPath: String, threads: Int, contextSize: Int): Long
    external fun nativeEmbed(handle: Long, text: String): FloatArray
    external fun nativeReleaseModel(handle: Long)
}
