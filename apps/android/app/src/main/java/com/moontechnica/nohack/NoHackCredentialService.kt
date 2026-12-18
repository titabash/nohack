package com.moontechnica.nohack

import android.app.PendingIntent
import android.content.Context
import android.content.Intent
import android.graphics.drawable.Icon
import android.os.CancellationSignal
import android.os.Build
import android.os.OutcomeReceiver
import androidx.annotation.RequiresApi
import androidx.credentials.exceptions.ClearCredentialException
import androidx.credentials.exceptions.CreateCredentialException
import androidx.credentials.exceptions.GetCredentialException
import androidx.credentials.provider.AuthenticationAction
import androidx.credentials.provider.BeginCreateCredentialRequest
import androidx.credentials.provider.BeginCreateCredentialResponse
import androidx.credentials.provider.BeginCreatePublicKeyCredentialRequest
import androidx.credentials.provider.BeginGetCredentialRequest
import androidx.credentials.provider.BeginGetCredentialResponse
import androidx.credentials.provider.BeginGetPublicKeyCredentialOption
import androidx.credentials.provider.CreateEntry
import androidx.credentials.provider.CredentialProviderService
import androidx.credentials.provider.ProviderClearCredentialStateRequest

/**
 * パスキーの作成とログインを、OS の画面（認証情報マネージャー）に出す（Android 14 以降）。
 * ここでは Vault を開かない。ロック中は、どのサイトのパスキーがあるかも読めないので、
 * ログインでは「ロックを解除」を出し、解除したあとに PasskeyActivity が候補を返す。
 */
@RequiresApi(Build.VERSION_CODES.UPSIDE_DOWN_CAKE)
class NoHackCredentialService : CredentialProviderService() {
    override fun onBeginCreateCredentialRequest(
        request: BeginCreateCredentialRequest,
        cancellationSignal: CancellationSignal,
        callback: OutcomeReceiver<BeginCreateCredentialResponse, CreateCredentialException>,
    ) {
        syncCoreLanguage(this)
        val response = BeginCreateCredentialResponse.Builder()
        if (request is BeginCreatePublicKeyCredentialRequest) {
            response.addCreateEntry(
                CreateEntry.Builder("NoHack", passkeyIntent(this, PasskeyActivity.CREATE, 1))
                    .setDescription(getString(R.string.save_on_device))
                    .setIcon(Icon.createWithResource(this, R.mipmap.ic_launcher))
                    .build()
            )
        }
        callback.onResult(response.build())
    }

    override fun onBeginGetCredentialRequest(
        request: BeginGetCredentialRequest,
        cancellationSignal: CancellationSignal,
        callback: OutcomeReceiver<BeginGetCredentialResponse, GetCredentialException>,
    ) {
        val response = BeginGetCredentialResponse.Builder()
        // Vault がまだ無ければ、パスキーもない。「ロックを解除」を出さない。
        if (request.beginGetCredentialOptions.any { it is BeginGetPublicKeyCredentialOption } && NoHackAutofillService.vaultExists(this)) {
            response.addAuthenticationAction(AuthenticationAction.Builder("NoHack", passkeyIntent(this, PasskeyActivity.UNLOCK, 2)).build())
        }
        callback.onResult(response.build())
    }

    /** サイトからのログアウト。NoHack は、サイトごとのログイン状態を持たない。 */
    override fun onClearCredentialStateRequest(
        request: ProviderClearCredentialStateRequest,
        cancellationSignal: CancellationSignal,
        callback: OutcomeReceiver<Void?, ClearCredentialException>,
    ) = callback.onResult(null)
}

/** PasskeyActivity を開く。頼まれた中身は OS が書き足して渡すので、書き換えを許す。
 * サービス（Android 14 以降）の外に置き、どの版の端末からも呼べるようにする。 */
fun passkeyIntent(context: Context, action: String, code: Int, fill: Intent.() -> Unit = {}): PendingIntent =
    PendingIntent.getActivity(
        context, code,
        Intent(context, PasskeyActivity::class.java).setAction(action).apply(fill),
        PendingIntent.FLAG_MUTABLE or PendingIntent.FLAG_UPDATE_CURRENT,
    )
