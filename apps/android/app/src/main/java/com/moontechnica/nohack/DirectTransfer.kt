package com.moontechnica.nohack

import android.content.Context
import android.content.pm.PackageManager
import androidx.credentials.providerevents.ProviderEventsManager
import androidx.credentials.providerevents.exception.ImportCredentialsCancellationException
import androidx.credentials.providerevents.exception.ImportCredentialsException
import androidx.credentials.providerevents.exception.ImportCredentialsNoExportOptionException
import androidx.credentials.providerevents.exception.ImportCredentialsProviderConfigurationException
import androidx.credentials.providerevents.transfer.CredentialTypes
import androidx.credentials.providerevents.transfer.ImportCredentialsRequest
import com.google.android.gms.common.ConnectionResult
import com.google.android.gms.common.GoogleApiAvailability
import kotlinx.coroutines.CancellationException
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.withContext

/**
 * ほかのパスワードマネージャーから、OS の仕組み（Credential Exchange。FIDO CXF）で直接受け取る。
 * 利用者が OS の画面で書き出し元のアプリを選ぶと、パスワード・パスキー（秘密鍵ごと）・2FA・メモがファイルを作らずに届く。
 * 受け取った中身はログに出さず、保存もしない。読むのはコア（importPreview）だけ。
 */
internal object DirectTransfer {
    /**
     * 受け渡しを仲立ちする Google Play 開発者サービスの、要る版。
     * providerevents-play-services（1.0.0-beta01）の MIN_GMS_APK_VERSION と同じ。ライブラリを上げたら合わせる。
     */
    private const val MIN_GMS_VERSION = 253800000

    /** 受け取る種類。カード・住所などは NoHack に置き場がないので頼まない。 */
    private val TYPES = setOf(
        CredentialTypes.CREDENTIAL_TYPE_BASIC_AUTH,
        CredentialTypes.CREDENTIAL_TYPE_PUBLIC_KEY,
        CredentialTypes.CREDENTIAL_TYPE_TOTP,
        CredentialTypes.CREDENTIAL_TYPE_NOTE,
    )

    /** 検証用（確認用のビルドだけ）: OS から受け取る代わりに使う見本（src/debug/assets の名前）。 */
    var debugSample: String? = null

    /** 受け取った中身（CXF の JSON を UTF-8 にしたもの）と、書き出したアプリの名前（分かれば）。中身は使い終わったら 0 で消すこと。 */
    class Received(val data: ByteArray, val appLabel: String?)

    /** 受け取れなかった理由。 */
    enum class Failure { Cancelled, NoExporter, Unsupported, Failed }

    class FailedException(val reason: Failure) : Exception()

    /** この端末で直接受け取れるか（Android 12 以上はアプリの最低版で満たす。あとは Google Play 開発者サービスの版）。 */
    fun available(context: Context): Boolean {
        if (BuildConfig.DEBUG && debugSample != null) return true
        return try {
            GoogleApiAvailability.getInstance().isGooglePlayServicesAvailable(context, MIN_GMS_VERSION) == ConnectionResult.SUCCESS
        } catch (e: Exception) {
            false
        }
    }

    /**
     * OS の画面を出して受け取る。`context` は画面（Activity）。利用者が取りやめたら FailedException(Cancelled)。
     * 受け取った JSON の文字列そのものは JVM では消せないので、すぐにバイト列にして参照を手放す。
     */
    suspend fun receive(context: Context): Received {
        debugSample?.takeIf { BuildConfig.DEBUG }?.let { name ->
            // 検証用: 本物の応答と同じ形（UTF-8 のバイト列）にして、同じ道筋に渡す。
            val bytes = withContext(Dispatchers.IO) {
                runCatching { context.assets.open(name).use { it.readBytes() } }.getOrNull()
            } ?: throw FailedException(Failure.Failed)
            return Received(bytes, null)
        }
        val response = try {
            ProviderEventsManager.create(context).importCredentials(context, ImportCredentialsRequest(TYPES, emptySet()))
        } catch (e: ImportCredentialsCancellationException) {
            throw FailedException(Failure.Cancelled)
        } catch (e: ImportCredentialsNoExportOptionException) {
            throw FailedException(Failure.NoExporter)
        } catch (e: ImportCredentialsProviderConfigurationException) {
            throw FailedException(Failure.Unsupported)
        } catch (e: ImportCredentialsException) {
            throw FailedException(Failure.Failed)
        } catch (e: CancellationException) {
            throw e
        } catch (e: Exception) {
            // ライブラリや Google Play 開発者サービスの思わぬ失敗でも、アプリを落とさない。
            throw FailedException(Failure.Failed)
        }
        val data = response.response.responseJson.toByteArray(Charsets.UTF_8)
        return Received(data, appLabel(context, response.callingAppInfo.packageName))
    }

    /** 書き出したアプリの表示名。見えなければ null（マニフェストの queries で、書き出しに応じるアプリだけ見える）。 */
    private fun appLabel(context: Context, packageName: String): String? = try {
        val pm = context.packageManager
        pm.getApplicationLabel(pm.getApplicationInfo(packageName, 0)).toString().takeIf { it.isNotBlank() }
    } catch (e: PackageManager.NameNotFoundException) {
        null
    }
}
