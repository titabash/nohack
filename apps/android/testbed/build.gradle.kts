// 自動入力を確かめるための、ログイン欄だけのアプリ（配布しない）。
plugins { id("com.android.application") }

android {
    namespace = "com.moontechnica.nohack.testbed"
    compileSdk = 37
    defaultConfig {
        applicationId = "com.moontechnica.nohack.testbed"
        minSdk = 31
        targetSdk = 36
        versionCode = 1
        versionName = "0.1.0"
    }
    compileOptions {
        sourceCompatibility = JavaVersion.VERSION_17
        targetCompatibility = JavaVersion.VERSION_17
    }
}

dependencies {
    // パスキーの作成とログインを頼む側（サイトのアプリ）の役。
    implementation("androidx.credentials:credentials:1.6.0")
}
