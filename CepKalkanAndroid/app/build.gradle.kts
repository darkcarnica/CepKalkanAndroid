plugins {
    id("com.android.application")
}

val ceriKeystorePath = System.getenv("CERI_KEYSTORE_PATH")
val ceriKeystorePassword = System.getenv("ANDROID_KEYSTORE_PASSWORD")
val ceriKeyPassword = System.getenv("ANDROID_KEY_PASSWORD")
val hasCeriSigning = !ceriKeystorePath.isNullOrBlank() &&
    !ceriKeystorePassword.isNullOrBlank() && !ceriKeyPassword.isNullOrBlank()

android {
    namespace = "com.example.cepkalkan"
    compileSdk = 37
    buildToolsVersion = "37.0.0"

    defaultConfig {
        applicationId = "com.example.cepkalkan"
        // API 24 keeps Android 7 support and includes the requested Android 8 (API 26) through Android 17 (API 37).
        minSdk = 24
        targetSdk = 37
        versionCode = 32
        versionName = "1.4.4"
        testInstrumentationRunner = "androidx.test.runner.AndroidJUnitRunner"
        ndk {
            // Match the ABIs already built by YARA-X. Unsupported devices keep the Kotlin command fallback.
            abiFilters += setOf("arm64-v8a", "armeabi-v7a", "x86_64")
        }
        externalNativeBuild {
            cmake {
                cppFlags += listOf("-std=c++17")
                arguments += listOf("-DANDROID_STL=c++_static")
            }
        }
    }

    signingConfigs {
        if (hasCeriSigning) {
            create("ceriStable") {
                storeFile = file(ceriKeystorePath!!)
                storePassword = ceriKeystorePassword
                keyAlias = "ceri-release"
                keyPassword = ceriKeyPassword
            }
        }
    }

    buildTypes {
        // Debug/test APKs always use Android's dedicated debug key.
        // Never expose the Play upload certificate on test APK artifacts.
        getByName("debug") {
            // Keep the Android Gradle Plugin's default debug signing configuration.
        }
        // Only Play release bundles use the private upload key.
        getByName("release") {
            isMinifyEnabled = false
            if (hasCeriSigning) {
                signingConfig = signingConfigs.getByName("ceriStable")
            }
        }
    }

    compileOptions {
        sourceCompatibility = JavaVersion.VERSION_17
        targetCompatibility = JavaVersion.VERSION_17
    }

    externalNativeBuild {
        cmake {
            path = file("src/main/cpp/CMakeLists.txt")
            version = "3.22.1"
        }
    }
}

dependencies {
    implementation("androidx.work:work-runtime-ktx:2.12.0")
    implementation(project(":yarax_android"))
    // Archive inspection: Java RAR reader plus Apache Commons Compress 7z support.
    implementation("com.github.junrar:junrar:8.1.2")
    implementation("org.apache.commons:commons-compress:1.28.0")
    implementation("org.tukaani:xz:1.13")
    runtimeOnly("org.slf4j:slf4j-nop:2.0.17")
    testImplementation("junit:junit:4.13.2")
    androidTestImplementation("androidx.test:runner:1.6.2")
    androidTestImplementation("androidx.test.ext:junit:1.2.1")
    androidTestImplementation("androidx.test:core:1.6.1")
}
