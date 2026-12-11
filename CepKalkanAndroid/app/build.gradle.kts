plugins {
    id("com.android.application")
    
}

android {
    namespace = "com.example.cepkalkan"
    compileSdk = 37

    defaultConfig {
        applicationId = "com.example.cepkalkan"
        minSdk = 24
        targetSdk = 37
        versionCode = 14
        versionName = "1.0.0"
    }

    buildTypes {
        getByName("release") {
            isMinifyEnabled = false
        }
    }

    compileOptions {
        sourceCompatibility = JavaVersion.VERSION_17
        targetCompatibility = JavaVersion.VERSION_17
    }

    kotlin {
        compilerOptions {
            jvmTarget = org.jetbrains.kotlin.gradle.dsl.JvmTarget.JVM_17
        }
    }
}

dependencies {
    implementation("androidx.work:work-runtime-ktx:2.12.0")
}
