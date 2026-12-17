package com.moontechnica.nohack

import android.app.Application
import android.os.Bundle
import android.view.WindowManager
import androidx.activity.compose.setContent
import androidx.activity.SystemBarStyle
import androidx.activity.enableEdgeToEdge
import androidx.fragment.app.FragmentActivity
import androidx.lifecycle.ViewModelProvider
import uniffi.mobile_core.installPlatformKeys
import java.lang.ref.WeakReference

class NoHackApp : Application() {
    override fun onCreate() {
        super.onCreate()
        // コア（Rust）が鍵を使うときは、端末の鍵ストアに頼む。
        installPlatformKeys(KeystoreKeys(this))
    }
}

class MainActivity : FragmentActivity() {
    private lateinit var model: AppModel
    private lateinit var approval: ApprovalModel
    private lateinit var shared: SharedModel

    override fun onCreate(savedInstanceState: Bundle?) {
        super.onCreate(savedInstanceState)
        // いつも暗い表示。上下のバーも暗い地に明るいアイコンにそろえる。
        enableEdgeToEdge(SystemBarStyle.dark(android.graphics.Color.TRANSPARENT), SystemBarStyle.dark(android.graphics.Color.TRANSPARENT))
        // 画面の写しや、アプリ切り替えの一覧に中身を出さない（確認用のビルドでは、画面を撮れるようにしておく）。
        if (!BuildConfig.DEBUG) {
            window.setFlags(WindowManager.LayoutParams.FLAG_SECURE, WindowManager.LayoutParams.FLAG_SECURE)
        }
        val provider = ViewModelProvider(this)
        model = provider[AppModel::class.java]
        approval = provider[ApprovalModel::class.java]
        shared = provider[SharedModel::class.java]
        setContent { NoHackTheme { Root(model, approval, shared) } }
        // 検証用: エミュレーターでは QR を読めないので、起動の引数でパソコンのペアリングコードを渡す。
        if (BuildConfig.DEBUG && savedInstanceState == null) {
            intent?.getStringExtra("nohack_pair_code")?.let { approval.pair(it) }
            // 検証用: 中継を使わずにつなぎ、この端末のコードを作っておく。
            if (intent?.getBooleanExtra("nohack_shared_direct", false) == true) shared.directOnly = true
            if (intent?.getBooleanExtra("nohack_shared_begin", false) == true) shared.begin()
            // 検証用: 相手がいないと出せない画面を、見本のデータで出す。
            intent?.getStringExtra("nohack_preview")?.let { showPreview(it, model, approval, shared) }
        }
    }

    override fun onStart() {
        super.onStart()
        KeystoreKeys.activity = WeakReference(this)
        approval.start()
        shared.start()
        // 前面に戻ったとき、施錠されていれば本人確認を始める。
        model.becameActive()
    }

    override fun onStop() {
        super.onStop()
        // 裏に回ったら、すぐ施錠する（画面の回転などでは施錠しない）。
        if (!isChangingConfigurations) {
            model.lockNow()
            approval.stop()
            shared.stop()
        }
    }
}
