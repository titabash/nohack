package com.moontechnica.nohack

import android.content.Intent
import android.net.Uri
import android.os.Bundle
import android.os.Handler
import android.os.Looper
import android.view.WindowManager
import androidx.activity.compose.BackHandler
import androidx.activity.compose.setContent
import androidx.activity.SystemBarStyle
import androidx.activity.enableEdgeToEdge
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.Spacer
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.height
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.size
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.verticalScroll
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.filled.Key
import androidx.compose.material.icons.filled.Warning
import androidx.compose.material.icons.outlined.Fingerprint
import androidx.compose.material.icons.outlined.Lock
import androidx.compose.material3.CircularProgressIndicator
import androidx.compose.material3.Icon
import androidx.compose.material3.Text
import androidx.compose.runtime.Composable
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.setValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.res.stringResource
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.text.style.TextAlign
import androidx.compose.ui.text.style.TextOverflow
import androidx.compose.ui.unit.dp
import androidx.credentials.CreatePublicKeyCredentialRequest
import androidx.credentials.CreatePublicKeyCredentialResponse
import androidx.credentials.GetCredentialResponse
import androidx.credentials.GetPublicKeyCredentialOption
import androidx.credentials.PublicKeyCredential
import androidx.credentials.exceptions.CreateCredentialUnknownException
import androidx.credentials.exceptions.GetCredentialUnknownException
import androidx.credentials.provider.BeginGetCredentialResponse
import androidx.credentials.provider.BeginGetPublicKeyCredentialOption
import androidx.credentials.provider.PendingIntentHandler
import androidx.credentials.provider.PublicKeyCredentialEntry
import androidx.fragment.app.FragmentActivity
import androidx.lifecycle.lifecycleScope
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.launch
import kotlinx.coroutines.withContext
import uniffi.mobile_core.MobileException
import uniffi.mobile_core.MobileVault
import uniffi.mobile_core.brandIcon
import java.lang.ref.WeakReference

/**
 * 本人確認を済ませた Vault を、次の画面へ渡すあいだだけ預かる。
 * ログインは「ロックを解除」→「パスキーを選ぶ」の 2 段になるので、選ぶたびに本人確認を繰り返さないため。
 * 受け取られなければ、30 秒で施錠する。
 */
private object UnlockedVault {
    private var vault: MobileVault? = null
    private val main = Handler(Looper.getMainLooper())
    private val expire = Runnable { take()?.lock() }

    @Synchronized
    fun keep(v: MobileVault) {
        vault?.lock()
        vault = v
        main.removeCallbacks(expire)
        main.postDelayed(expire, 30_000)
    }

    @Synchronized
    fun take(): MobileVault? = vault.also { vault = null; main.removeCallbacks(expire) }
}

/** OS の画面から呼ばれて、パスキーを作る・候補を出す・署名する。結果は OS を通してサイトへ返す。 */
class PasskeyActivity : FragmentActivity() {
    private sealed interface Phase {
        data class Working(val text: String) : Phase
        data class Confirm(val site: String, val user: String) : Phase
        data class Failed(val title: String, val text: String, val retry: Boolean) : Phase
    }

    private var phase by mutableStateOf<Phase>(Phase.Working(""))
    private var started = false
    private var busy = false

    override fun onCreate(savedInstanceState: Bundle?) {
        super.onCreate(savedInstanceState)
        // いつも暗い表示。上下のバーも暗い地に明るいアイコンにそろえる。
        enableEdgeToEdge(SystemBarStyle.dark(android.graphics.Color.TRANSPARENT), SystemBarStyle.dark(android.graphics.Color.TRANSPARENT))
        if (!BuildConfig.DEBUG) {
            window.setFlags(WindowManager.LayoutParams.FLAG_SECURE, WindowManager.LayoutParams.FLAG_SECURE)
        }
        syncCoreLanguage(this)
        phase = Phase.Working(getString(R.string.checking))
        // 検証用: OS の画面がないと出せない画面を、見本で出す（確認用のビルドだけ）。
        if (BuildConfig.DEBUG) intent.getStringExtra(PREVIEW_EXTRA)?.let { preview ->
            started = true
            when (preview) {
                "passkey-create" -> {
                    intent.action = CREATE
                    phase = Phase.Confirm("github.com", "octo-dev")
                }
                "passkey-locked" -> {
                    intent.action = UNLOCK
                    phase = Phase.Failed(getString(R.string.locked_title), getString(R.string.passkey_need_verify), retry = true)
                }
                else -> {
                    intent.action = UNLOCK
                    phase = Phase.Failed(getString(R.string.no_passkey_title), getString(R.string.no_passkey_text), retry = false)
                }
            }
        }
        setContent { NoHackTheme { Content() } }
    }

    override fun onStart() {
        super.onStart()
        KeystoreKeys.activity = WeakReference(this)
        if (started) return
        started = true
        if (intent.action == CREATE) {
            // 作る前に、どのサイトの誰のパスキーかを見せて確かめる。
            val options = try { createOptions() } catch (e: Exception) { null }
            phase = if (options == null) Phase.Failed(getString(R.string.cannot_create), getString(R.string.create_unreadable), retry = false)
            else Phase.Confirm(options.rpId, options.userName.ifEmpty { options.displayName })
        } else {
            run()
        }
    }

    private fun createOptions(): CreateOptions {
        val request = PendingIntentHandler.retrieveProviderCreateCredentialRequest(intent) ?: throw IllegalStateException()
        return CreateOptions((request.callingRequest as CreatePublicKeyCredentialRequest).requestJson)
    }

    /** 頼まれたことを実行する。本人確認の画面が出るので、画面を止めない別スレッドで。 */
    private fun run() {
        if (busy) return
        busy = true
        val before = phase
        phase = Phase.Working(getString(R.string.verifying))
        lifecycleScope.launch {
            try {
                val result = withContext(Dispatchers.IO) {
                    when (intent.action) {
                        CREATE -> create()
                        UNLOCK -> candidates()
                        else -> assert()
                    }
                }
                setResult(RESULT_OK, result)
                finish()
            } catch (e: PasskeyRefused) {
                phase = Phase.Failed(e.title, e.detail, retry = false)
            } catch (e: MobileException.Cancelled) {
                // 本人確認をやめた。作成なら確認の画面に戻り、ほかはやり直せるようにする。
                phase = if (before is Phase.Confirm) before else Phase.Failed(getString(R.string.locked_title), getString(R.string.passkey_need_verify), retry = true)
            } catch (e: MobileException.Failed) {
                phase = Phase.Failed(getString(R.string.failed_title), e.detail, retry = true)
            } catch (e: Exception) {
                phase = Phase.Failed(getString(R.string.failed_title), getString(R.string.try_again), retry = true)
            }
            busy = false
        }
    }

    private fun openVault(): MobileVault {
        val vault = MobileVault(dataDir(application).path)
        if (!vault.status().exists) throw PasskeyRefused(getString(R.string.no_vault_title), getString(R.string.no_vault_text))
        vault.unlock()
        return vault
    }

    /** パスキーを作って、サイトへ返す中身を用意する。 */
    private fun create(): Intent {
        val request = PendingIntentHandler.retrieveProviderCreateCredentialRequest(intent) ?: throw IllegalStateException()
        val calling = request.callingRequest as CreatePublicKeyCredentialRequest
        val options = CreateOptions(calling.requestJson)
        if (!options.acceptsEs256) throw PasskeyRefused(getString(R.string.cannot_create), getString(R.string.es256_unsupported))
        val caller = verifyCaller(this, request.callingAppInfo, options.rpId, "webauthn.create", options.challenge, calling.clientDataHash)
        val vault = openVault()
        val registration = try {
            vault.passkeyCreate(options.rpId, options.userName, options.displayName, options.userHandle, caller.clientDataHash)
        } finally {
            vault.lock()
        }
        return Intent().also {
            PendingIntentHandler.setCreateCredentialResponse(it, CreatePublicKeyCredentialResponse(registrationJson(registration, caller)))
        }
    }

    /** ロックを解除して、このサイトで使えるパスキーを OS の画面に並べる。 */
    private fun candidates(): Intent {
        val request = PendingIntentHandler.retrieveBeginGetCredentialRequest(intent) ?: throw IllegalStateException()
        // ブラウザが名乗ったページの場所がサイトと合わないなら、ロックを解除する前に断る。署名の直前にも、もう一度確かめる。
        val info = request.callingAppInfo
        if (info != null && info.isOriginPopulated()) {
            for (option in request.beginGetCredentialOptions.filterIsInstance<BeginGetPublicKeyCredentialOption>()) {
                val wanted = GetOptions(option.requestJson)
                verifyCaller(this, info, wanted.rpId, "webauthn.get", wanted.challenge, option.clientDataHash)
            }
        }
        val vault = openVault()
        val passkeys = vault.passkeys()
        val response = BeginGetCredentialResponse.Builder()
        var count = 0
        for (option in request.beginGetCredentialOptions.filterIsInstance<BeginGetPublicKeyCredentialOption>()) {
            val wanted = GetOptions(option.requestJson)
            for (passkey in passkeys.filter { it.rpId == wanted.rpId && wanted.allows(it.credentialId) }) {
                val open = passkeyIntent(this, ASSERT, 100 + count++) {
                    // どのパスキーかを、行ごとに区別する。
                    data = Uri.parse("nohack://passkey/" + b64(passkey.credentialId))
                }
                response.addCredentialEntry(
                    PublicKeyCredentialEntry.Builder(this, passkey.userName.ifEmpty { wanted.rpId }, open, option).setDisplayName(wanted.rpId).build()
                )
            }
        }
        if (count == 0) {
            vault.lock()
            throw PasskeyRefused(getString(R.string.no_passkey_title), getString(R.string.no_passkey_text))
        }
        UnlockedVault.keep(vault)
        return Intent().also { PendingIntentHandler.setBeginGetCredentialResponse(it, response.build()) }
    }

    /** 選ばれたパスキーで署名して、サイトへ返す中身を用意する。 */
    private fun assert(): Intent {
        val request = PendingIntentHandler.retrieveProviderGetCredentialRequest(intent) ?: throw IllegalStateException()
        val option = request.credentialOptions.filterIsInstance<GetPublicKeyCredentialOption>().firstOrNull() ?: throw IllegalStateException()
        val credentialId = unb64(intent.data?.lastPathSegment ?: throw IllegalStateException())
        val options = GetOptions(option.requestJson)
        val kept = UnlockedVault.take()
        val caller = try {
            verifyCaller(this, request.callingAppInfo, options.rpId, "webauthn.get", options.challenge, option.clientDataHash)
        } catch (e: Exception) {
            kept?.lock()
            throw e
        }
        val vault = kept ?: openVault()
        val assertion = try {
            vault.passkeyAssert(options.rpId, credentialId, caller.clientDataHash)
        } finally {
            vault.lock()
        }
        return Intent().also {
            PendingIntentHandler.setGetCredentialResponse(it, GetCredentialResponse(PublicKeyCredential(assertionJson(assertion, caller))))
        }
    }

    private fun cancel() {
        setResult(RESULT_CANCELED)
        finish()
    }

    /** 失敗を、頼んできたアプリに伝えて閉じる。 */
    private fun fail(reason: String) {
        val result = Intent()
        when (intent.action) {
            CREATE -> PendingIntentHandler.setCreateCredentialException(result, CreateCredentialUnknownException(reason))
            // ロック解除の段階では、「使えるものは無い」と OS に返す。失敗を返すと、OS の画面が空のまま残る。理由は、この画面で伝えてある。
            UNLOCK -> PendingIntentHandler.setBeginGetCredentialResponse(result, BeginGetCredentialResponse.Builder().build())
            else -> PendingIntentHandler.setGetCredentialException(result, GetCredentialUnknownException(reason))
        }
        setResult(RESULT_OK, result)
        finish()
    }

    @Composable
    private fun Content() {
        val p = LocalPalette.current
        val creating = intent.action == CREATE
        BackHandler { cancel() }
        BottomSheetFrame(onDismiss = { cancel() }) {
            SheetHeader(stringResource(if (creating) R.string.create_passkey else R.string.passkey_sign_in), null) { cancel() }
            when (val now = phase) {
                is Phase.Working -> Row(
                    Modifier.fillMaxWidth().padding(horizontal = 20.dp).padding(top = 28.dp, bottom = 44.dp),
                    horizontalArrangement = Arrangement.Center, verticalAlignment = Alignment.CenterVertically,
                ) {
                    CircularProgressIndicator(color = p.accent, strokeWidth = 2.5.dp, modifier = Modifier.size(22.dp))
                    Text(now.text, Modifier.padding(start = 12.dp), color = p.muted, style = Type.sub)
                }
                is Phase.Confirm -> Column(
                    Modifier.fillMaxWidth().verticalScroll(rememberScrollState()).padding(horizontal = 20.dp).padding(top = 8.dp, bottom = 20.dp),
                    verticalArrangement = Arrangement.spacedBy(14.dp),
                ) {
                    // どのサイトの、だれのパスキーか。偽のサイトを見分けられるように、サイトの名前は途中で切らない。
                    CardBox(spacing = 0.dp, padding = 0.dp) {
                        FactRow(stringResource(R.string.fact_site), icon = { FactIcon(Icons.Filled.Key) }) { DomainText(now.site) }
                        if (now.user.isNotEmpty()) {
                            CardLine()
                            FactRow(stringResource(R.string.fact_account), icon = { ItemMark(now.site, remember(now.site) { brandIcon(now.site) }, size = 30.dp) }) {
                                Text(now.user, color = p.text, style = Type.sub, fontWeight = FontWeight.SemiBold, maxLines = 2, overflow = TextOverflow.Ellipsis)
                            }
                        }
                    }
                    Column(verticalArrangement = Arrangement.spacedBy(8.dp)) {
                        Bullet(stringResource(R.string.passkey_bullet1))
                        Bullet(stringResource(R.string.passkey_bullet2))
                    }
                    PrimaryButton(stringResource(R.string.create_passkey), Modifier.padding(top = 4.dp), icon = Icons.Outlined.Fingerprint) { run() }
                }
                is Phase.Failed -> Column(
                    Modifier.fillMaxWidth().verticalScroll(rememberScrollState()).padding(horizontal = 20.dp).padding(top = 12.dp, bottom = 20.dp),
                    horizontalAlignment = Alignment.CenterHorizontally,
                ) {
                    IconBadge(if (now.retry) Icons.Outlined.Lock else Icons.Filled.Warning, tint = if (now.retry) p.accent else p.warn, size = 64.dp)
                    Text(now.title, Modifier.padding(top = 14.dp), color = p.text, style = Type.heading, fontWeight = FontWeight.Bold, textAlign = TextAlign.Center)
                    Text(now.text, Modifier.padding(top = 4.dp), color = p.muted, style = Type.sub, textAlign = TextAlign.Center)
                    Spacer(Modifier.height(20.dp))
                    // 閉じるのは、上の帯の ×。
                    if (now.retry) {
                        PrimaryButton(stringResource(R.string.unlock), icon = Icons.Outlined.Fingerprint) { run() }
                    }
                }
            }
        }
    }

    companion object {
        const val CREATE = "com.moontechnica.nohack.PASSKEY_CREATE"
        const val UNLOCK = "com.moontechnica.nohack.PASSKEY_UNLOCK"
        const val ASSERT = "com.moontechnica.nohack.PASSKEY_ASSERT"
    }
}
