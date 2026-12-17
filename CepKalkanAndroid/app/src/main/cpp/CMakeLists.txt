cmake_minimum_required(VERSION 3.22.1)
project(cepkalkan_bilge LANGUAGES C CXX)

include(FetchContent)

# Bilge's exact "bilge" pre-tokenizer support was merged into llama.cpp on
# 2026-12-11. Do not downgrade this commit: older Android wrappers cannot load
# the exact-tokenizer GGUF and may tokenize Turkish suffixes incorrectly.
set(CERI_LLAMA_CPP_COMMIT "5303dd9c7bf2ce61248dff810d091d7b5a5b9f89" CACHE STRING "Pinned llama.cpp commit")

set(BUILD_SHARED_LIBS OFF CACHE BOOL "" FORCE)
set(LLAMA_BUILD_IS_DEV OFF CACHE BOOL "" FORCE)
set(LLAMA_BUILD_COMMON OFF CACHE BOOL "" FORCE)
set(LLAMA_BUILD_TESTS OFF CACHE BOOL "" FORCE)
set(LLAMA_BUILD_TOOLS OFF CACHE BOOL "" FORCE)
set(LLAMA_BUILD_EXAMPLES OFF CACHE BOOL "" FORCE)
set(LLAMA_BUILD_SERVER OFF CACHE BOOL "" FORCE)
set(LLAMA_BUILD_APP OFF CACHE BOOL "" FORCE)
set(LLAMA_BUILD_UI OFF CACHE BOOL "" FORCE)
set(LLAMA_OPENSSL OFF CACHE BOOL "" FORCE)
set(LLAMA_SUBPROCESS OFF CACHE BOOL "" FORCE)

set(GGML_NATIVE OFF CACHE BOOL "" FORCE)
set(GGML_OPENMP OFF CACHE BOOL "" FORCE)
set(GGML_LLAMAFILE OFF CACHE BOOL "" FORCE)
set(GGML_VULKAN OFF CACHE BOOL "" FORCE)
set(GGML_CUDA OFF CACHE BOOL "" FORCE)
set(GGML_METAL OFF CACHE BOOL "" FORCE)
set(GGML_BLAS OFF CACHE BOOL "" FORCE)
set(GGML_ACCELERATE OFF CACHE BOOL "" FORCE)
set(GGML_OPENCL OFF CACHE BOOL "" FORCE)
set(GGML_BACKEND_DL OFF CACHE BOOL "" FORCE)
set(GGML_BUILD_TESTS OFF CACHE BOOL "" FORCE)
set(GGML_BUILD_EXAMPLES OFF CACHE BOOL "" FORCE)
set(CMAKE_POSITION_INDEPENDENT_CODE ON)

FetchContent_Declare(
    llama_cpp
    GIT_REPOSITORY https://github.com/ggml-org/llama.cpp.git
    GIT_TAG ${CERI_LLAMA_CPP_COMMIT}
    GIT_SUBMODULES ggml
    GIT_SUBMODULES_RECURSE TRUE
)
FetchContent_MakeAvailable(llama_cpp)

# The pinned llama.cpp revision uses 4 GiB and 8 GiB size_t constants.
# Those values overflow to zero on armeabi-v7a (32-bit), which can silently
# change the lazy-read threshold and quantization buffer limit. Keep the ABI
# supported, but use explicit 32-bit-safe limits only for that ABI.
if(ANDROID AND ANDROID_ABI STREQUAL "armeabi-v7a")
    function(ceri_patch_llama_cpp_constant relative_path old_text new_text)
        set(target_file "${llama_cpp_SOURCE_DIR}/${relative_path}")
        if(NOT EXISTS "${target_file}")
            message(FATAL_ERROR "Çeri 32-bit compatibility patch: missing ${target_file}")
        endif()

        file(READ "${target_file}" source_text)
        string(FIND "${source_text}" "${old_text}" original_index)
        if(original_index EQUAL -1)
            # CMake may be reconfigured using the already-patched FetchContent tree.
            string(FIND "${source_text}" "${new_text}" patched_index)
            if(patched_index EQUAL -1)
                message(FATAL_ERROR
                    "Çeri 32-bit compatibility patch: expected llama.cpp constant not found in ${relative_path}")
            endif()
            message(STATUS "Çeri 32-bit compatibility patch already present: ${relative_path}")
            return()
        endif()

        string(REPLACE "${old_text}" "${new_text}" patched_text "${source_text}")
        file(WRITE "${target_file}" "${patched_text}")
        message(STATUS "Applied Çeri 32-bit compatibility patch: ${relative_path}")
    endfunction()

    # A 4 GiB margin cannot be represented by 32-bit size_t. Saturating it
    # disables the optional RAM-pinning budget on 32-bit devices.
    ceri_patch_llama_cpp_constant(
        "src/llama-moe-cache.cpp"
        "const size_t margin = 4ull*1024*1024*1024;"
        "const size_t margin = static_cast<size_t>(-1);"
    )

    # 32-bit size_t cannot describe a tensor larger than the original 4 GiB
    # auto-lazy-read threshold, so saturate the threshold instead of wrapping it to zero.
    ceri_patch_llama_cpp_constant(
        "src/llama-model-loader.cpp"
        "constexpr size_t auto_min_size = 4ull * 1024 * 1024 * 1024;"
        "constexpr size_t auto_min_size = static_cast<size_t>(-1);"
    )

    # Keep quantization's fallback buffer useful and bounded on 32-bit targets.
    ceri_patch_llama_cpp_constant(
        "src/llama-quant.cpp"
        "static const size_t LLAMA_QUANT_MAX_BUF_SIZE = 8ull*1024*1024*1024;"
        "static const size_t LLAMA_QUANT_MAX_BUF_SIZE = 256ull * 1024 * 1024;"
    )
endif()

add_library(cepkalkan_bilge SHARED bilge_jni.cpp)
target_include_directories(cepkalkan_bilge PRIVATE ${llama_cpp_SOURCE_DIR}/include)
target_compile_features(cepkalkan_bilge PRIVATE cxx_std_17)
target_compile_options(cepkalkan_bilge PRIVATE -Wno-deprecated-declarations)

find_library(android-log-lib log)
find_library(android-lib android)
target_link_libraries(cepkalkan_bilge PRIVATE llama ${android-log-lib} ${android-lib})
