plugins {
    id("com.android.application")
}

val ceriKeystorePath = System.getenv("CERI_KEYSTORE_PATH")
val ceriKeystorePassword = System.getenv("ANDROID_KEYSTORE_PASSWORD")
val hasCeriSigning = !ceriKeystorePath.isNullOrBlank() && !ceriKeystorePassword.isNullOrBlank()

android {
    namespace = "com.example.cepkalkan"
    compileSdk = 37
    buildToolsVersion = "37.0.0"

    defaultConfig {
        applicationId = "com.example.cepkalkan"
        minSdk = 24
        targetSdk = 37
        versionCode = 25
        versionName = "1.2.0"
    }

    signingConfigs {
        if (hasCeriSigning) {
            create("ceriStable") {
                storeFile = file(ceriKeystorePath!!)
                storePassword = ceriKeystorePassword
                keyAlias = "ceri-release"
                keyPassword = ceriKeystorePassword
            }
        }
    }

    buildTypes {
        getByName("debug") {
            if (hasCeriSigning) signingConfig = signingConfigs.getByName("ceriStable")
        }
        getByName("release") {
            isMinifyEnabled = false
            if (hasCeriSigning) signingConfig = signingConfigs.getByName("ceriStable")
        }
    }

    compileOptions {
        sourceCompatibility = JavaVersion.VERSION_17
        targetCompatibility = JavaVersion.VERSION_17
    }
}

dependencies {
    implementation("androidx.work:work-runtime-ktx:2.12.0")
    testImplementation("junit:junit:4.13.2")
}
