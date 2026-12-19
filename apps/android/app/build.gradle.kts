import java.util.Properties

plugins {
    id("com.android.application")
    id("org.jetbrains.kotlin.plugin.compose")
}

// 版は、リリースの CI が scripts/set-version.py で apps/android/version.properties に書く。
// 手元のビルドは 0.0.0（アプリ内の更新を確かめない）。
val versionProps = Properties().apply {
    rootProject.file("version.properties").takeIf { it.exists() }?.inputStream()?.use { load(it) }
}

// 配布用の署名。リリースの CI が環境変数で渡す。なければ署名しない（手元のビルド）。
val releaseKeystore = System.getenv("NOHACK_KEYSTORE")?.let { file(it) }?.takeIf { it.exists() }

android {
    namespace = "com.moontechnica.nohack"
    compileSdk = 37

    defaultConfig {
        applicationId = "com.moontechnica.nohack"
        // Keystore の鍵合意（ECDH）は Android 12 から。
        minSdk = 31
        targetSdk = 36
        versionCode = versionProps.getProperty("versionCode", "1").toInt()
        versionName = versionProps.getProperty("versionName", "0.0.0")
        // コア（Rust）は scripts/build-android-core.sh が jniLibs に置く。
        ndk { abiFilters += listOf("arm64-v8a") }
    }
    signingConfigs {
        if (releaseKeystore != null) {
            create("release") {
                storeFile = releaseKeystore
                storePassword = System.getenv("NOHACK_KEYSTORE_PASSWORD")
                keyAlias = System.getenv("NOHACK_KEY_ALIAS")
                keyPassword = System.getenv("NOHACK_KEY_PASSWORD")
            }
        }
    }
    buildTypes {
        release {
            isMinifyEnabled = false
            if (releaseKeystore != null) signingConfig = signingConfigs.getByName("release")
        }
    }
    compileOptions {
        sourceCompatibility = JavaVersion.VERSION_17
        targetCompatibility = JavaVersion.VERSION_17
    }
    buildFeatures {
        compose = true
        buildConfig = true
    }
    // コアの結び付けコード（UniFFI が生成する）。
    sourceSets { getByName("main") { kotlin.srcDir("../Generated") } }
}

dependencies {
    implementation(platform("androidx.compose:compose-bom:2026.09.00"))
    implementation("androidx.compose.ui:ui")
    implementation("androidx.compose.material3:material3")
    implementation("androidx.compose.material:material-icons-extended")
    implementation("androidx.activity:activity-compose:1.11.0")
    implementation("androidx.lifecycle:lifecycle-viewmodel-compose:2.10.0")
    implementation("androidx.lifecycle:lifecycle-runtime-compose:2.10.0")
    implementation("androidx.fragment:fragment:1.9.1")
    implementation("androidx.biometric:biometric:1.1.0")
    implementation("androidx.autofill:autofill:1.3.0")
    implementation("androidx.credentials:credentials:1.6.0")
    // ほかのパスワードマネージャーから OS の仕組みで直接受け取る（FIDO CXF。Google Play 開発者サービスが仲立ちする）。
    implementation("androidx.credentials.providerevents:providerevents:1.0.0-beta01")
    implementation("androidx.credentials.providerevents:providerevents-play-services:1.0.0-beta01")
    implementation("androidx.camera:camera-camera2:1.6.0")
    implementation("androidx.camera:camera-lifecycle:1.6.0")
    implementation("androidx.camera:camera-view:1.6.0")
    implementation("com.google.zxing:core:3.5.3")
    // 復旧に使うデータの預け先（利用者の Google アカウントのバックアップ。OAuth の登録は要らない）。
    implementation("com.google.android.gms:play-services-auth-blockstore:16.4.0")
    implementation("org.jetbrains.kotlinx:kotlinx-coroutines-android:1.10.2")
    // UniFFI の Kotlin は JNA でコアを呼ぶ。
    implementation("net.java.dev.jna:jna:5.17.0@aar")
}
