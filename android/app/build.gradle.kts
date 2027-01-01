plugins {
    id("com.android.application")
    id("org.jetbrains.kotlin.android")
}

android {
    namespace = "app.phishdesk"
    compileSdk = 34

    defaultConfig {
        applicationId = "app.phishdesk"
        minSdk = 26
        targetSdk = 34
        versionCode = 1
        versionName = "1.0.0"
    }

    // A release build is signed with the keystore the CI supplies, or with the
    // debug key when there is none, so anyone can build a sideloadable APK.
    signingConfigs {
        create("release") {
            val store = System.getenv("PHISHDESK_KEYSTORE")
            if (store != null) {
                storeFile = file(store)
                storePassword = System.getenv("PHISHDESK_KEYSTORE_PASSWORD")
                keyAlias = System.getenv("PHISHDESK_KEY_ALIAS")
                keyPassword = System.getenv("PHISHDESK_KEY_PASSWORD")
            }
        }
    }

    buildTypes {
        release {
            isMinifyEnabled = false
            signingConfig = if (System.getenv("PHISHDESK_KEYSTORE") != null) {
                signingConfigs.getByName("release")
            } else {
                signingConfigs.getByName("debug")
            }
        }
    }

    compileOptions {
        sourceCompatibility = JavaVersion.VERSION_17
        targetCompatibility = JavaVersion.VERSION_17
    }
    kotlinOptions { jvmTarget = "17" }
}

dependencies {
    implementation("androidx.appcompat:appcompat:1.7.0")
    implementation("androidx.core:core-ktx:1.13.1")
    implementation("androidx.webkit:webkit:1.11.0")
    implementation("androidx.constraintlayout:constraintlayout:2.1.4")
}
