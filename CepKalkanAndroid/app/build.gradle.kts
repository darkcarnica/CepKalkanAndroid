plugins {
    id("com.android.application")
    id("org.jetbrains.kotlin.android")
}

val releaseSigningConfigured = !System.getenv("CERI_KEYSTORE_BASE64").isNullOrBlank()
val releaseStoreFile = layout.buildDirectory.file("signing/ceri-release.keystore").get().asFile
if (releaseSigningConfigured) {
    releaseStoreFile.parentFile.mkdirs()
    releaseStoreFile.writeBytes(
        java.util.Base64.getDecoder().decode(System.getenv("CERI_KEYSTORE_BASE64"))
    )
}

android {
    namespace = "com.example.cepkalkan"
    compileSdk = 35

    defaultConfig {
        applicationId = "com.example.cepkalkan"
        minSdk = 24
        targetSdk = 35
        versionCode = 6
        versionName = "0.5.0"
    }

    signingConfigs {
        create("release") {
            if (releaseSigningConfigured) {
                storeFile = releaseStoreFile
                storePassword = System.getenv("CERI_KEYSTORE_PASSWORD")
                keyAlias = System.getenv("CERI_KEY_ALIAS")
                keyPassword = System.getenv("CERI_KEY_PASSWORD")
            }
        }
    }

    buildTypes {
        getByName("release") {
            isMinifyEnabled = false
            if (releaseSigningConfigured) {
                signingConfig = signingConfigs.getByName("release")
            }
        }
    }

    compileOptions {
        sourceCompatibility = JavaVersion.VERSION_17
        targetCompatibility = JavaVersion.VERSION_17
    }

    kotlinOptions {
        jvmTarget = "17"
    }
}

dependencies {
    implementation("androidx.work:work-runtime-ktx:2.12.0")
}
