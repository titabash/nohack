package com.moontechnica.nohack

import android.content.Context
import android.util.Base64
import androidx.credentials.provider.CallingAppInfo
import org.json.JSONArray
import org.json.JSONObject
import uniffi.mobile_core.PasskeyAssertion
import uniffi.mobile_core.PasskeyRegistration
import java.net.HttpURLConnection
import java.net.URL
import java.security.MessageDigest

// パスキー（WebAuthn）のやり取りを組み立てる部品。鍵を作る・署名するのはコア（Rust）で、ここは入出力の形を整えるだけ。

internal fun b64(bytes: ByteArray): String = Base64.encodeToString(bytes, Base64.URL_SAFE or Base64.NO_PADDING or Base64.NO_WRAP)
internal fun unb64(text: String): ByteArray = Base64.decode(text, Base64.URL_SAFE or Base64.NO_PADDING or Base64.NO_WRAP)
internal fun sha256(bytes: ByteArray): ByteArray = MessageDigest.getInstance("SHA-256").digest(bytes)

/** 画面に出して、利用者に伝える失敗。 */
class PasskeyRefused(val title: String, val detail: String) : Exception(detail)

/** サイトがパスキーの作成を頼むときの中身。 */
class CreateOptions(json: String) {
    private val root = JSONObject(json)
    val rpId: String = root.getJSONObject("rp").optString("id").lowercase()
    val rpName: String = root.getJSONObject("rp").optString("name")
    val userName: String = root.getJSONObject("user").optString("name")
    val displayName: String = root.getJSONObject("user").optString("displayName").ifEmpty { userName }
    val userHandle: ByteArray = unb64(root.getJSONObject("user").getString("id"))
    val challenge: String = root.getString("challenge")

    /** NoHack が作れる鍵（ES256）を、サイトが受け付けるか。 */
    val acceptsEs256: Boolean = root.optJSONArray("pubKeyCredParams").let { params ->
        params == null || (0 until params.length()).any { params.getJSONObject(it).optInt("alg") == -7 }
    }
}

/** サイトがパスキーでのログインを頼むときの中身。 */
class GetOptions(json: String) {
    private val root = JSONObject(json)
    val rpId: String = root.optString("rpId").lowercase()
    val challenge: String = root.getString("challenge")

    /** サイトが指定したパスキー。空なら、そのサイトのものはどれでもよい。 */
    val allowed: List<ByteArray> = root.optJSONArray("allowCredentials").let { list ->
        if (list == null) emptyList() else (0 until list.length()).map { unb64(list.getJSONObject(it).getString("id")) }
    }

    fun allows(credentialId: ByteArray) = allowed.isEmpty() || allowed.any { it.contentEquals(credentialId) }
}

/**
 * 頼んできた相手を確かめた結果。
 * `clientDataJson` は相手に返す文面。ブラウザが文面のハッシュだけを渡してきたときは、文面はブラウザが持っているので空。
 */
class Caller(val clientDataHash: ByteArray, val clientDataJson: ByteArray?)

private const val TESTBED = "com.moontechnica.nohack.testbed"

/** 確認用ビルドでだけ、見本アプリをブラウザの一覧に足す。ブラウザからの流れを、ブラウザなしで確かめるため。 */
private fun withTestbed(allowlist: String, info: CallingAppInfo): String {
    if (!BuildConfig.DEBUG || info.packageName != TESTBED) return allowlist
    val signers = info.signingInfoCompat.apkContentsSigners
    if (signers.size != 1) return allowlist
    val fingerprint = sha256(signers[0].toByteArray()).joinToString(":") { "%02X".format(it) }
    val json = JSONObject(allowlist)
    json.getJSONArray("apps").put(
        JSONObject().put("type", "android").put(
            "info",
            JSONObject().put("package_name", TESTBED)
                .put("signatures", JSONArray().put(JSONObject().put("build", "release").put("cert_fingerprint_sha256", fingerprint))),
        ),
    )
    return json.toString()
}

/**
 * 頼んできたアプリが、そのサイト（rpId）のパスキーを使ってよい相手かを確かめて、署名に含める文面を決める。
 * 通信するので、画面を止めない別スレッドで呼ぶ。
 */
fun verifyCaller(context: Context, info: CallingAppInfo, rpId: String, type: String, challenge: String, providedHash: ByteArray?): Caller {
    if (!Regex("^[a-z0-9]([a-z0-9.-]*[a-z0-9])?$").matches(rpId) || !rpId.contains('.')) {
        throw PasskeyRefused(context.getString(R.string.site_unverified), context.getString(R.string.bad_rp, rpId))
    }
    val origin: String
    if (info.isOriginPopulated()) {
        // ブラウザ。名乗ったページの場所を信じてよいのは、一覧にあるブラウザだけ。
        val allowlist = try {
            context.assets.open("passkey_privileged_apps.json").bufferedReader().use { it.readText() }
        } catch (e: Exception) {
            throw PasskeyRefused(context.getString(R.string.browser_unsupported), context.getString(R.string.browser_passkeys_unsupported))
        }
        origin = try {
            info.getOrigin(withTestbed(allowlist, info))
        } catch (e: Exception) {
            null
        } ?: throw PasskeyRefused(context.getString(R.string.browser_unsupported), context.getString(R.string.browser_not_listed, info.packageName))
        val host = try { URL(origin).host.lowercase() } catch (e: Exception) { "" }
        if (host != rpId && !host.endsWith(".$rpId")) {
            throw PasskeyRefused(context.getString(R.string.site_mismatch), context.getString(R.string.site_mismatch_text, host, rpId))
        }
        if (providedHash != null) return Caller(providedHash, null)
    } else {
        // ふつうのアプリ。サイトが「このアプリは自分のもの」と公開しているかを確かめる。
        val signers = info.signingInfoCompat.apkContentsSigners
        if (signers.size != 1) throw PasskeyRefused(context.getString(R.string.app_unverified), context.getString(R.string.app_signature))
        val fingerprint = sha256(signers[0].toByteArray())
        val trustedForTesting = BuildConfig.DEBUG && info.packageName == TESTBED
        if (!trustedForTesting && !siteVouchesFor(rpId, info.packageName, fingerprint)) {
            throw PasskeyRefused(context.getString(R.string.app_unverified), context.getString(R.string.app_not_vouched, rpId, info.packageName))
        }
        origin = "android:apk-key-hash:" + b64(fingerprint)
    }
    val json = JSONObject().put("type", type).put("challenge", challenge).put("origin", origin).put("crossOrigin", false)
    if (!info.isOriginPopulated()) json.put("androidPackageName", info.packageName)
    val bytes = json.toString().replace("\\/", "/").toByteArray()
    return Caller(sha256(bytes), bytes)
}

/** サイトの assetlinks.json に、このアプリ（パッケージ名と署名）がログイン情報を使ってよい相手として載っているか。 */
private fun siteVouchesFor(rpId: String, packageName: String, fingerprint: ByteArray): Boolean {
    val wanted = fingerprint.joinToString(":") { "%02X".format(it) }
    return try {
        val connection = URL("https://$rpId/.well-known/assetlinks.json").openConnection() as HttpURLConnection
        connection.instanceFollowRedirects = false
        connection.connectTimeout = 5000
        connection.readTimeout = 5000
        try {
            if (connection.responseCode != 200) return false
            val statements = JSONArray(connection.inputStream.bufferedReader().use { it.readText() })
            (0 until statements.length()).any { i ->
                val statement = statements.getJSONObject(i)
                val relations = statement.optJSONArray("relation") ?: JSONArray()
                val target = statement.optJSONObject("target") ?: JSONObject()
                val prints = target.optJSONArray("sha256_cert_fingerprints") ?: JSONArray()
                (0 until relations.length()).any { relations.optString(it) == "delegate_permission/common.get_login_creds" } &&
                    target.optString("namespace") == "android_app" && target.optString("package_name") == packageName &&
                    (0 until prints.length()).any { prints.optString(it).uppercase() == wanted }
            }
        } finally {
            connection.disconnect()
        }
    } catch (e: Exception) {
        false
    }
}

/** パスキーを作った結果を、サイトへ返す形（RegistrationResponseJSON）にする。 */
fun registrationJson(registration: PasskeyRegistration, caller: Caller): String {
    val authData = (Cbor(registration.attestationObject).read() as Map<*, *>)["authData"] as ByteArray
    val response = JSONObject()
        .put("clientDataJSON", b64(caller.clientDataJson ?: ByteArray(0)))
        .put("attestationObject", b64(registration.attestationObject))
        .put("authenticatorData", b64(authData))
        .put("transports", JSONArray().put("internal"))
        .put("publicKeyAlgorithm", -7)
    publicKeyOf(authData)?.let { response.put("publicKey", b64(it)) }
    return credentialJson(registration.credentialId, response)
        .put("clientExtensionResults", JSONObject().put("credProps", JSONObject().put("rk", true)))
        .toString()
}

/** パスキーで署名した結果を、サイトへ返す形（AuthenticationResponseJSON）にする。 */
fun assertionJson(assertion: PasskeyAssertion, caller: Caller): String {
    val response = JSONObject()
        .put("clientDataJSON", b64(caller.clientDataJson ?: ByteArray(0)))
        .put("authenticatorData", b64(assertion.authenticatorData))
        .put("signature", b64(assertion.signature))
        .put("userHandle", b64(assertion.userHandle))
    return credentialJson(assertion.credentialId, response).put("clientExtensionResults", JSONObject()).toString()
}

private fun credentialJson(credentialId: ByteArray, response: JSONObject) = JSONObject()
    .put("id", b64(credentialId))
    .put("rawId", b64(credentialId))
    .put("type", "public-key")
    .put("authenticatorAttachment", "platform")
    .put("response", response)

/** 認証器のデータから、公開鍵（P-256）を取り出して、サイトが読める形（SubjectPublicKeyInfo）にする。 */
private fun publicKeyOf(authData: ByteArray): ByteArray? = try {
    // サイトのハッシュ 32 + 旗 1 + 回数 4 + 認証器の種類 16 のあとに、ID の長さ 2 と ID、鍵（COSE）が続く。
    val idLength = ((authData[53].toInt() and 0xff) shl 8) or (authData[54].toInt() and 0xff)
    val key = Cbor(authData, 55 + idLength).read() as Map<*, *>
    val x = key[-2L] as ByteArray
    val y = key[-3L] as ByteArray
    val header = "3059301306072a8648ce3d020106082a8648ce3d030107034200".chunked(2).map { it.toInt(16).toByte() }.toByteArray()
    header + byteArrayOf(4) + x + y
} catch (e: Exception) {
    null
}

/** CBOR を読む、必要な分だけの読み取り器（整数・バイト列・文字列・配列・連想配列）。 */
private class Cbor(private val data: ByteArray, private var at: Int = 0) {
    fun read(): Any? {
        val first = data[at++].toInt() and 0xff
        val info = first and 31
        val n: Long = when (info) {
            in 0..23 -> info.toLong()
            24 -> number(1)
            25 -> number(2)
            26 -> number(4)
            27 -> number(8)
            else -> throw IllegalArgumentException("CBOR")
        }
        return when (first shr 5) {
            0 -> n
            1 -> -1 - n
            2 -> data.copyOfRange(at, at + n.toInt()).also { at += n.toInt() }
            3 -> String(data, at, n.toInt(), Charsets.UTF_8).also { at += n.toInt() }
            4 -> List(n.toInt()) { read() }
            5 -> LinkedHashMap<Any?, Any?>().also { map -> repeat(n.toInt()) { val key = read(); map[key] = read() } }
            6 -> read()
            else -> null
        }
    }

    private fun number(bytes: Int): Long {
        var value = 0L
        repeat(bytes) { value = (value shl 8) or (data[at++].toLong() and 0xff) }
        return value
    }
}
