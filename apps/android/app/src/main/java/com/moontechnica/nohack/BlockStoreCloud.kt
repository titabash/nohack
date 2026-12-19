package com.moontechnica.nohack

import android.app.KeyguardManager
import android.content.Context
import com.google.android.gms.auth.blockstore.Blockstore
import com.google.android.gms.auth.blockstore.DeleteBytesRequest
import com.google.android.gms.auth.blockstore.RetrieveBytesRequest
import com.google.android.gms.auth.blockstore.StoreBytesData
import com.google.android.gms.common.ConnectionResult
import com.google.android.gms.common.GoogleApiAvailability
import com.google.android.gms.tasks.Task
import com.google.android.gms.tasks.Tasks
import uniffi.mobile_core.CloudStoreException
import uniffi.mobile_core.PlatformCloudStore
import java.util.concurrent.TimeUnit

/**
 * 復旧に使うデータの預け先（Google の Block Store）。コア（Rust）から呼ばれる。
 *
 * Block Store は Google Play 開発者サービスの API で、アプリごとの小さなデータを、利用者の Google アカウントの
 * バックアップに載せる。OAuth の登録もサインインの画面も要らない。上限は 1 件 4 KB・1 アプリ 16 件
 * （復旧断片は 1 個 100 文字ほど）。
 *
 * 守りの前提:
 * - 画面ロックがある端末（Android 9 以降）では、バックアップは端末間で暗号化され、Google にも読めない。
 *   そのときだけ `isEndToEndEncrypted` が真になり、コアは復旧断片を 2 個預ける。
 * - 画面ロックがなければ、Google から中身が見える置き場所として扱い、コアは 1 個しか預けない
 *   （復旧の備えは「まだ」のままになり、画面ロックの設定を案内する）。
 *
 * どの操作も、ほかのプロセス（Google Play 開発者サービス）の返事を待つ。メインスレッドからは呼べない
 * （コアの呼び出しは、どれも別スレッドで行っている）。値は記録（ログ）に出さない。
 *
 * 未監査。実機での確認はまだ（クラウドへのバックアップと、新しい端末への復元を含む）。
 */
class BlockStoreCloud(private val app: Context) : PlatformCloudStore {
    private val client by lazy { Blockstore.getClient(app) }

    private fun <T> await(task: Task<T>): T = try {
        Tasks.await(task, 15, TimeUnit.SECONDS)
    } catch (e: Exception) {
        throw CloudStoreException.Failed()
    }

    override fun isAvailable(): Boolean = try {
        GoogleApiAvailability.getInstance().isGooglePlayServicesAvailable(app) == ConnectionResult.SUCCESS
    } catch (e: Exception) {
        false
    }

    override fun isEndToEndEncrypted(): Boolean {
        if (!isAvailable()) return false
        // 画面ロック（PIN・パターン・パスワード）がなければ、端末間の暗号化はない。
        if (app.getSystemService(KeyguardManager::class.java)?.isDeviceSecure != true) return false
        return await(client.isEndToEndEncryptionAvailable) == true
    }

    override fun put(key: String, value: ByteArray) {
        if (!isAvailable()) throw CloudStoreException.Unavailable()
        // クラウドのバックアップにも載せる（端末を替えても、同じ Google アカウントで戻る）。
        val data = StoreBytesData.Builder().setBytes(value).setKey(key).setShouldBackupToCloud(true).build()
        await(client.storeBytes(data))
    }

    override fun get(key: String): ByteArray? {
        if (!isAvailable()) throw CloudStoreException.Unavailable()
        val found = await(client.retrieveBytes(RetrieveBytesRequest.Builder().setKeys(listOf(key)).build()))
        return found.blockstoreDataMap[key]?.bytes
    }

    override fun remove(key: String) {
        if (!isAvailable()) throw CloudStoreException.Unavailable()
        await(client.deleteBytes(DeleteBytesRequest.Builder().setKeys(listOf(key)).build()))
    }
}
