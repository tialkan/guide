plugins {
    id("com.android.application")
    id("org.jetbrains.kotlin.plugin.compose")
}

// Yayın imzası yalnız ortamdan okunur; anahtar deposu ve parolalar depoya girmez. Biri eksikse release imzasız kalır.
val releaseSigning = listOf(
    "GUIDE_ANDROID_KEYSTORE", "GUIDE_ANDROID_KEYSTORE_PASSWORD", "GUIDE_ANDROID_KEY_ALIAS", "GUIDE_ANDROID_KEY_PASSWORD",
).associateWith { providers.environmentVariable(it).orNull.orEmpty() }
val missingSigning = releaseSigning.filterValues { it.isBlank() }.keys.toList()

android {
    namespace = "tr.edu.aybu.guide"
    compileSdk = 36

    defaultConfig {
        applicationId = "tr.edu.aybu.guide" // yer tutucu
        minSdk = 26
        targetSdk = 36
        versionCode = 3
        versionName = "0.1.2"
        testInstrumentationRunner = "androidx.test.runner.AndroidJUnitRunner"
        ndk { abiFilters += listOf("arm64-v8a", "x86_64") }
    }

    signingConfigs {
        if (missingSigning.isEmpty()) create("release") {
            storeFile = file(releaseSigning.getValue("GUIDE_ANDROID_KEYSTORE"))
            storePassword = releaseSigning.getValue("GUIDE_ANDROID_KEYSTORE_PASSWORD")
            keyAlias = releaseSigning.getValue("GUIDE_ANDROID_KEY_ALIAS")
            keyPassword = releaseSigning.getValue("GUIDE_ANDROID_KEY_PASSWORD")
        }
    }

    buildTypes {
        release {
            // Değişkenler yoksa null kalır ve `assembleRelease` imzasız APK üretir.
            signingConfig = signingConfigs.findByName("release")
            isMinifyEnabled = false
            proguardFiles(getDefaultProguardFile("proguard-android-optimize.txt"), "proguard-rules.pro")
        }
    }
    compileOptions {
        sourceCompatibility = JavaVersion.VERSION_17
        targetCompatibility = JavaVersion.VERSION_17
    }
    buildFeatures { compose = true }
    packaging {
        jniLibs { useLegacyPackaging = false }
    }
    // Birim testleri telefonsuz koşar; android.jar'ın boş gövdeleri hata yerine varsayılan değer döner.
    testOptions { unitTests.isReturnDefaultValues = true }
}

tasks.matching { it.name == "assembleRelease" || it.name == "bundleRelease" }.configureEach {
    val missing = missingSigning.joinToString()
    if (missing.isNotEmpty()) doLast {
        logger.warn("UYARI: release çıktısı İMZASIZ ve telefona kurulamaz. Eksik ortam değişkenleri: $missing")
    }
}

dependencies {
    val bom = platform("androidx.compose:compose-bom:2026.02.01")
    implementation(bom)
    implementation("androidx.activity:activity-compose:1.10.1")
    implementation("androidx.compose.material3:material3")
    implementation("androidx.compose.ui:ui")
    implementation("org.jetbrains.kotlinx:kotlinx-coroutines-android:1.10.2")
    implementation("net.java.dev.jna:jna:5.17.0@aar")

    testImplementation("junit:junit:4.13.2")

    androidTestImplementation(bom)
    androidTestImplementation("androidx.compose.ui:ui-test-junit4")
    androidTestImplementation("androidx.test:runner:1.6.2")
    androidTestImplementation("androidx.test.ext:junit:1.2.1")
    debugImplementation("androidx.compose.ui:ui-test-manifest")
}
