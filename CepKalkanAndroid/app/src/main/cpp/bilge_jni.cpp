#include <jni.h>
#include <android/log.h>

#include <algorithm>
#include <cmath>
#include <cstdint>
#include <mutex>
#include <string>
#include <vector>

#include "llama.h"

#define CERI_LOG_TAG "CeriBilge"
#define CERI_LOGE(...) __android_log_print(ANDROID_LOG_ERROR, CERI_LOG_TAG, __VA_ARGS__)

namespace {
struct BilgeHandle {
    llama_model * model = nullptr;
    llama_context * context = nullptr;
    int32_t dimensions = 0;
    uint32_t context_size = 0;
};

std::once_flag backend_once;

std::string from_java(JNIEnv * env, jstring value) {
    if (value == nullptr) return {};
    const char * chars = env->GetStringUTFChars(value, nullptr);
    if (chars == nullptr) return {};
    std::string result(chars);
    env->ReleaseStringUTFChars(value, chars);
    return result;
}

std::vector<llama_token> tokenize(const llama_vocab * vocab, const std::string & text) {
    if (text.empty()) return {};
    int32_t required = llama_tokenize(
        vocab, text.data(), static_cast<int32_t>(text.size()), nullptr, 0, true, false
    );
    if (required >= 0 || required == INT32_MIN) return {};
    std::vector<llama_token> tokens(static_cast<size_t>(-required));
    const int32_t actual = llama_tokenize(
        vocab, text.data(), static_cast<int32_t>(text.size()),
        tokens.data(), static_cast<int32_t>(tokens.size()), true, false
    );
    if (actual <= 0) return {};
    tokens.resize(static_cast<size_t>(actual));
    return tokens;
}
} // namespace

extern "C" {

JNIEXPORT jlong JNICALL
Java_com_example_cepkalkan_BilgeEmbeddingNative_nativeLoadModel(
    JNIEnv * env, jobject, jstring model_path, jint requested_threads, jint requested_context
) {
    std::call_once(backend_once, [] { llama_backend_init(); });

    const std::string path = from_java(env, model_path);
    if (path.empty()) return 0;

    llama_model_params model_params = llama_model_default_params();
    model_params.n_gpu_layers = 0;
    model_params.load_mode = LLAMA_LOAD_MODE_MMAP;

    // Explicitly disable all detected accelerators. Çeri uses CPU inference only.
    static ggml_backend_dev_t no_devices[1] = { nullptr };
    model_params.devices = no_devices;

    llama_model * model = llama_model_load_from_file(path.c_str(), model_params);
    if (model == nullptr) {
        CERI_LOGE("Bilge GGUF model could not be loaded");
        return 0;
    }

    const int32_t dimensions = llama_model_n_embd_out(model);
    if (dimensions != 2048) {
        CERI_LOGE("Unexpected Bilge embedding size: %d", dimensions);
        llama_model_free(model);
        return 0;
    }

    const uint32_t context_size = static_cast<uint32_t>(
        std::clamp(requested_context, 64, 512)
    );
    const int32_t thread_count = std::clamp(requested_threads, 1, 6);

    llama_context_params context_params = llama_context_default_params();
    context_params.n_ctx = context_size;
    context_params.n_batch = context_size;
    context_params.n_ubatch = std::min<uint32_t>(128, context_size);
    context_params.n_seq_max = 1;
    context_params.n_threads = thread_count;
    context_params.n_threads_batch = thread_count;
    context_params.pooling_type = LLAMA_POOLING_TYPE_MEAN;
    context_params.attention_type = LLAMA_ATTENTION_TYPE_NON_CAUSAL;
    context_params.embeddings = true;
    context_params.offload_kqv = false;
    context_params.op_offload = false;
    context_params.no_perf = true;

    llama_context * context = llama_init_from_model(model, context_params);
    if (context == nullptr) {
        CERI_LOGE("Bilge inference context could not be created");
        llama_model_free(model);
        return 0;
    }

    auto * handle = new BilgeHandle();
    handle->model = model;
    handle->context = context;
    handle->dimensions = dimensions;
    handle->context_size = context_size;
    return reinterpret_cast<jlong>(handle);
}

JNIEXPORT jfloatArray JNICALL
Java_com_example_cepkalkan_BilgeEmbeddingNative_nativeEmbed(
    JNIEnv * env, jobject, jlong opaque_handle, jstring input
) {
    auto * handle = reinterpret_cast<BilgeHandle *>(opaque_handle);
    if (handle == nullptr || handle->model == nullptr || handle->context == nullptr) {
        return env->NewFloatArray(0);
    }

    const std::string text = from_java(env, input);
    if (text.empty()) return env->NewFloatArray(0);

    const auto * vocab = llama_model_get_vocab(handle->model);
    std::vector<llama_token> tokens = tokenize(vocab, text);
    if (tokens.empty() || tokens.size() > handle->context_size) {
        CERI_LOGE("Input is empty, invalid or exceeds the Bilge context limit");
        return env->NewFloatArray(0);
    }

    llama_memory_clear(llama_get_memory(handle->context), true);
    llama_batch batch = llama_batch_get_one(tokens.data(), static_cast<int32_t>(tokens.size()));
    const int32_t decode_status = llama_decode(handle->context, batch);
    if (decode_status != 0) {
        CERI_LOGE("Bilge embedding decode failed: %d", decode_status);
        llama_memory_clear(llama_get_memory(handle->context), true);
        return env->NewFloatArray(0);
    }

    const float * source = llama_get_embeddings_seq(handle->context, 0);
    if (source == nullptr) {
        CERI_LOGE("Bilge did not return a mean-pooled sequence embedding");
        llama_memory_clear(llama_get_memory(handle->context), true);
        return env->NewFloatArray(0);
    }

    std::vector<float> normalized(source, source + handle->dimensions);
    double squared_norm = 0.0;
    for (float value : normalized) squared_norm += static_cast<double>(value) * value;
    const double norm = std::sqrt(squared_norm);
    if (!std::isfinite(norm) || norm <= 0.0) {
        llama_memory_clear(llama_get_memory(handle->context), true);
        return env->NewFloatArray(0);
    }
    for (float & value : normalized) value = static_cast<float>(value / norm);

    jfloatArray output = env->NewFloatArray(handle->dimensions);
    if (output != nullptr) {
        env->SetFloatArrayRegion(output, 0, handle->dimensions, normalized.data());
    }
    llama_memory_clear(llama_get_memory(handle->context), true);
    return output;
}

JNIEXPORT void JNICALL
Java_com_example_cepkalkan_BilgeEmbeddingNative_nativeReleaseModel(
    JNIEnv *, jobject, jlong opaque_handle
) {
    auto * handle = reinterpret_cast<BilgeHandle *>(opaque_handle);
    if (handle == nullptr) return;
    if (handle->context != nullptr) llama_free(handle->context);
    if (handle->model != nullptr) llama_model_free(handle->model);
    delete handle;
}

} // extern "C"
