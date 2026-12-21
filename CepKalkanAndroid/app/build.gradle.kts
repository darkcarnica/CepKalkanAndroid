plugins {
    id("com.android.application")
}

// The private Staging debug APK uses its own stable certificate.
// These variables are intentionally separate from the Production/Play signing variables below.
val ceriStagingKeystorePath = System.getenv("CERI_STAGING_KEYSTORE_PATH")
val ceriStagingKeystorePassword = System.getenv("CERI_STAGING_KEYSTORE_PASSWORD")
val hasCeriStagingSigning = !ceriStagingKeystorePath.isNullOrBlank() &&
    !ceriStagingKeystorePassword.isNullOrBlank()

val ceriKeystorePath = System.getenv("CERI_KEYSTORE_PATH")
val ceriKeystorePassword = System.getenv("ANDROID_KEYSTORE_PASSWORD")
val ceriKeyPassword = System.getenv("ANDROID_KEY_PASSWORD")
val hasCeriSigning = !ceriKeystorePath.isNullOrBlank() &&
    !ceriKeystorePassword.isNullOrBlank() && !ceriKeyPassword.isNullOrBlank()

android {
    buildFeatures {
        buildConfig = true
    }

    namespace = "com.example.cepkalkan"
    compileSdk = 37
    buildToolsVersion = "37.0.0"

    defaultConfig {
        applicationId = "com.example.cepkalkan"
        // API 24 keeps Android 7 support and includes the requested Android 8 (API 26) through Android 17 (API 37).
        minSdk = 24
        targetSdk = 37
        versionCode = 29
        versionName = "1.4.1"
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
        if (hasCeriStagingSigning) {
            create("ceriStaging") {
                storeFile = file(ceriStagingKeystorePath!!)
                storePassword = ceriStagingKeystorePassword
                keyAlias = "ceri-staging"
                keyPassword = ceriStagingKeystorePassword
            }
        }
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
            // Debug installs as a separate app and targets only the private staging Space.
            applicationIdSuffix = ".staging"
            versionNameSuffix = "-staging"
            buildConfigField("String", "CERI_BASE_URL", "\"https://darkcarnica-cepkalkanceri-staging.hf.space\"")
            buildConfigField("boolean", "CERI_PRIVATE_SPACE", "true")
            buildConfigField("boolean", "CERI_USE_EXTRACTIVE_ANSWER", "true")
            // CI supplies a persistent Staging-only certificate. Local debug builds may use
            // Android's default debug key when the private CI signing variables are absent.
            if (hasCeriStagingSigning) {
                signingConfig = signingConfigs.getByName("ceriStaging")
            }
        }
        // Only Play release bundles use the private upload key.
        getByName("release") {
            // Release builds continue to target the existing production API.
            buildConfigField("String", "CERI_BASE_URL", "\"https://darkcarnica-cepkalkanceri.hf.space\"")
            buildConfigField("boolean", "CERI_PRIVATE_SPACE", "false")
            buildConfigField("boolean", "CERI_USE_EXTRACTIVE_ANSWER", "false")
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
    testImplementation("junit:junit:4.13.2")
    androidTestImplementation("androidx.test:runner:1.6.2")
    androidTestImplementation("androidx.test.ext:junit:1.2.1")
    androidTestImplementation("androidx.test:core:1.6.1")
}
