package com.moontechnica.nohack

import android.util.Base64
import androidx.credentials.CreatePublicKeyCredentialRequest
import androidx.credentials.CreatePublicKeyCredentialResponse
import androidx.credentials.CredentialManager
import androidx.credentials.GetCredentialRequest
import androidx.credentials.GetPublicKeyCredentialOption
import androidx.credentials.PublicKeyCredential
import androidx.credentials.exceptions.CreateCredentialCancellationException
import androidx.credentials.exceptions.GetCredentialCancellationException
import androidx.fragment.app.FragmentActivity
import kotlinx.coroutines.runBlocking
import org.json.JSONArray
import org.json.JSONObject
import uniffi.mobile_core.PasskeyPromptException
import uniffi.mobile_core.PasskeySignature
import uniffi.mobile_core.PlatformPasskeys

/**
 * コア（Rust）が、端末の一覧の変更を承認してもらうために使う OS のパスキーの画面。
 * コアの処理のスレッドから呼ばれ、利用者の操作が終わるまで待つ。
 *
 * アプリと、パスキーの住所（ドメイン）の関連付け（assetlinks.json）が要る。ないと、OS が必ず断る。
 */
class OsPasskeys : PlatformPasskeys {
    private fun text(bytes: ByteArray) = Base64.encodeToString(bytes, Base64.URL_SAFE or Base64.NO_PADDING or Base64.NO_WRAP)

    private fun JSONObject.bytes(name: String) = Base64.decode(getString(name), Base64.URL_SAFE)

    private fun credentials(ids: List<ByteArray>) = JSONArray(ids.map { JSONObject().put("type", "public-key").put("id", text(it)) })

    /** 前面の画面の上に出す。失敗の理由は、利用者が閉じたか、使えないかの 2 つにまとめる。 */
    private fun <T> ask(work: suspend (FragmentActivity) -> T): T {
        val activity = KeystoreKeys.activity?.get() ?: throw PasskeyPromptException.Unavailable()
        return try {
            runBlocking { work(activity) }
        } catch (_: CreateCredentialCancellationException) {
            throw PasskeyPromptException.Cancelled()
        } catch (_: GetCredentialCancellationException) {
            throw PasskeyPromptException.Cancelled()
        } catch (_: Exception) {
            throw PasskeyPromptException.Unavailable()
        }
    }

    override fun create(rpId: String, name: String, userId: ByteArray, challenge: ByteArray, existing: List<ByteArray>): ByteArray {
        val request = JSONObject()
            .put("rp", JSONObject().put("id", rpId).put("name", name))
            .put("user", JSONObject().put("id", text(userId)).put("name", name).put("displayName", name))
            .put("challenge", text(challenge))
            .put("pubKeyCredParams", JSONArray().put(JSONObject().put("type", "public-key").put("alg", -7)))
            .put("excludeCredentials", credentials(existing))
            .put("authenticatorSelection", JSONObject().put("residentKey", "required").put("requireResidentKey", true).put("userVerification", "required"))
            .put("attestation", "none")
            // 復旧でも同じパスキーを使えるように、PRF（パスキーから鍵を導く機能）も頼んでおく。
            .put("extensions", JSONObject().put("prf", JSONObject()))
        return ask { activity ->
            val made = CredentialManager.create(activity).createCredential(activity, CreatePublicKeyCredentialRequest(request.toString()))
            JSONObject((made as CreatePublicKeyCredentialResponse).registrationResponseJson).getJSONObject("response").bytes("attestationObject")
        }
    }

    override fun sign(rpId: String, challenge: ByteArray, allowed: List<ByteArray>): PasskeySignature {
        val request = JSONObject()
            .put("rpId", rpId)
            .put("challenge", text(challenge))
            .put("allowCredentials", credentials(allowed))
            .put("userVerification", "required")
        return ask { activity ->
            val options = GetCredentialRequest(listOf(GetPublicKeyCredentialOption(request.toString())))
            val found = CredentialManager.create(activity).getCredential(activity, options).credential as PublicKeyCredential
            val answer = JSONObject(found.authenticationResponseJson)
            val response = answer.getJSONObject("response")
            PasskeySignature(answer.bytes("rawId"), response.bytes("authenticatorData"), response.bytes("clientDataJSON"), response.bytes("signature"))
        }
    }
}
