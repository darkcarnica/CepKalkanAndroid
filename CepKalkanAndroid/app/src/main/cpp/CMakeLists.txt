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
    GIT_SHALLOW TRUE
    GIT_SUBMODULES ggml
    GIT_SUBMODULES_RECURSE TRUE
)
FetchContent_MakeAvailable(llama_cpp)

add_library(cepkalkan_bilge SHARED bilge_jni.cpp)
target_include_directories(cepkalkan_bilge PRIVATE ${llama_cpp_SOURCE_DIR}/include)
target_compile_features(cepkalkan_bilge PRIVATE cxx_std_17)
target_compile_options(cepkalkan_bilge PRIVATE -Wno-deprecated-declarations)

find_library(android-log-lib log)
find_library(android-lib android)
target_link_libraries(cepkalkan_bilge PRIVATE llama ${android-log-lib} ${android-lib})
