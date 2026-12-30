package com.moontechnica.nohack

import android.app.Application
import android.content.Context
import android.content.Intent
import android.content.res.Configuration
import android.os.Bundle
import android.os.Handler
import android.os.Looper
import android.view.WindowManager
import androidx.activity.compose.setContent
import androidx.activity.SystemBarStyle
import androidx.activity.enableEdgeToEdge
import androidx.fragment.app.FragmentActivity
import androidx.lifecycle.ViewModelProvider
import uniffi.mobile_core.installCloudStore
import uniffi.mobile_core.installPlatformKeys
import uniffi.mobile_core.installPlatformPasskeys
import uniffi.mobile_core.setLanguage
import java.lang.ref.WeakReference

class NoHackApp : Application() {
    override fun onCreate() {
        super.onCreate()
        // コア（Rust）が鍵を使うときは、端末の鍵ストアに頼む。
        installPlatformKeys(KeystoreKeys(this))
        installPlatformPasskeys(OsPasskeys())
        // 復旧に使うデータの預け先（利用者の Google アカウントのバックアップ。Block Store）。
        installCloudStore(BlockStoreCloud(this))
        syncCoreLanguage(this)
    }

    override fun onConfigurationChanged(newConfig: Configuration) {
        super.onConfigurationChanged(newConfig)
        syncCoreLanguage(this)
    }
}

/** 検証用の起動の引数（見本の画面の名前）。 */
internal const val PREVIEW_EXTRA = "nohack_preview"

/**
 * コア（Rust）が返す文言（失敗の理由・本人確認の理由など）を、アプリの表示言語にそろえる。
 * アプリごとの言語（端末の設定 → アプリ → 言語）を選んでいれば、その言語になる。
 */
fun syncCoreLanguage(context: Context) {
    runCatching { setLanguage(context.resources.configuration.locales[0].toLanguageTag()) }
}

class MainActivity : FragmentActivity() {
    private lateinit var model: AppModel
    private lateinit var approval: ApprovalModel
    private lateinit var shared: SharedModel
    private val handler = Handler(Looper.getMainLooper())

    /** ファイルを選ぶ画面から戻らないまま期限を過ぎたときの施錠。 */
    private val lockLater = Runnable { lockAll() }

    /** 裏に回ったときの施錠。 */
    private fun lockAll() {
        model.lockNow()
        approval.stop()
        shared.stop()
    }

    override fun onCreate(savedInstanceState: Bundle?) {
        super.onCreate(savedInstanceState)
        syncCoreLanguage(this)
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
            // 検証用: 「ほかのアプリから直接受け取る」で、OS の代わりに見本の CXF（src/debug/assets）を受け取る。
            intent?.getStringExtra("nohack_cxf_sample")?.let { DirectTransfer.debugSample = it }
            // 検証用: 相手がいないと出せない画面を、見本のデータで出す。
            intent?.getStringExtra(PREVIEW_EXTRA)?.let { name ->
                when {
                    // 自動入力・パスキーの小さな画面は、見本の一覧の上に出す。
                    name.startsWith("autofill") -> {
                        showPreview(this, "list", model, approval, shared)
                        approval.sheet = false
                        startActivity(Intent(this, AutofillActivity::class.java).putExtra(PREVIEW_EXTRA, name))
                    }
                    name.startsWith("passkey") -> {
                        showPreview(this, "list", model, approval, shared)
                        approval.sheet = false
                        startActivity(Intent(this, PasskeyActivity::class.java).putExtra(PREVIEW_EXTRA, name))
                    }
                    else -> showPreview(this, name, model, approval, shared)
                }
            }
        }
    }

    override fun onStart() {
        super.onStart()
        handler.removeCallbacks(lockLater)
        KeystoreKeys.activity = WeakReference(this)
        approval.start()
        shared.start()
        // 前面に戻ったとき、施錠されていれば本人確認を始める。
        model.becameActive()
    }

    override fun onResume() {
        super.onResume()
        // 前面にいる間だけ、パソコンでの変更をすぐ受け取る。
        shared.resume()
    }

    override fun onPause() {
        super.onPause()
        shared.pause()
    }

    override fun onDestroy() {
        // ファイルを選んでいる間に閉じられたら、待たずに施錠する。
        if (handler.hasCallbacks(lockLater)) {
            handler.removeCallbacks(lockLater)
            lockAll()
        }
        super.onDestroy()
    }

    override fun onStop() {
        super.onStop()
        // 裏に回ったら、すぐ施錠する（画面の回転などでは施錠しない）。
        if (!isChangingConfigurations) {
            // 移行のファイルを選ぶ OS の画面へ移っただけなら、戻ってくるまで待つ（期限を過ぎたら施錠する）。
            val grace = model.pickerGraceLeft()
            if (grace != null) handler.postDelayed(lockLater, grace) else lockAll()
        }
    }
}
