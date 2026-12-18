package com.moontechnica.nohack

import android.app.KeyguardManager
import android.content.Context
import android.os.Looper
import android.security.keystore.KeyGenParameterSpec
import android.security.keystore.KeyInfo
import android.security.keystore.KeyPermanentlyInvalidatedException
import android.security.keystore.KeyProperties
import android.security.keystore.UserNotAuthenticatedException
import androidx.biometric.BiometricManager.Authenticators
import androidx.biometric.BiometricPrompt
import androidx.core.content.ContextCompat
import androidx.fragment.app.FragmentActivity
import uniffi.mobile_core.KeyStoreException
import uniffi.mobile_core.PlatformKeys
import java.lang.ref.WeakReference
import java.math.BigInteger
import java.security.AlgorithmParameters
import java.security.KeyFactory
import java.security.KeyPairGenerator
import java.security.KeyStore
import java.security.PrivateKey
import java.security.Signature
import java.security.interfaces.ECPublicKey
import java.security.spec.ECGenParameterSpec
import java.security.spec.ECParameterSpec
import java.security.spec.ECPoint
import java.security.spec.ECPublicKeySpec
import java.util.UUID
import java.util.concurrent.CountDownLatch
import javax.crypto.KeyAgreement

/**
 * 端末の鍵ストア（Android Keystore）での鍵の操作。コア（Rust）から呼ばれる。
 *
 * 鍵は鍵ストアの中で作り、取り出せない。コアに渡すのは、鍵の別名（参照）と、公開鍵・署名・
 * 鍵合意の結果だけ。本人確認つきの鍵は、指紋・顔・画面ロックの確認から数秒の間しか使えない
 * （鍵ストアが強制する）。使う前には、必ず確認の画面を出す。
 *
 * 未監査。
 */
class KeystoreKeys(private val app: Context) : PlatformKeys {
    companion object {
        /** 本人確認の画面を出す先（いま前面の画面）。 */
        @Volatile
        var activity: WeakReference<FragmentActivity>? = null

        private const val STORE = "AndroidKeyStore"

        /** 本人確認が済んでから、鍵を使える秒数。確認の直後に 1 回使うだけなので、短くする。 */
        private const val AUTH_VALID_SECONDS = 5
    }

    private val store: KeyStore by lazy { KeyStore.getInstance(STORE).apply { load(null) } }

    private val p256: ECParameterSpec by lazy {
        AlgorithmParameters.getInstance("EC").apply { init(ECGenParameterSpec("secp256r1")) }
            .getParameterSpec(ECParameterSpec::class.java)
    }

    override fun generate(signing: Boolean, userVerification: Boolean): ByteArray {
        val alias = "nohack." + UUID.randomUUID()
        val purpose = if (signing) KeyProperties.PURPOSE_SIGN else KeyProperties.PURPOSE_AGREE_KEY
        val spec = KeyGenParameterSpec.Builder(alias, purpose)
            .setAlgorithmParameterSpec(ECGenParameterSpec("secp256r1"))
            .apply {
                if (signing) setDigests(KeyProperties.DIGEST_SHA256)
                if (userVerification) {
                    setUserAuthenticationRequired(true)
                    setUserAuthenticationParameters(
                        AUTH_VALID_SECONDS,
                        KeyProperties.AUTH_BIOMETRIC_STRONG or KeyProperties.AUTH_DEVICE_CREDENTIAL,
                    )
                }
            }
            .build()
        try {
            KeyPairGenerator.getInstance(KeyProperties.KEY_ALGORITHM_EC, STORE).apply { initialize(spec) }.generateKeyPair()
        } catch (e: Exception) {
            // 本人確認つきの鍵は、画面ロックが設定されていないと作れない。
            val secure = app.getSystemService(KeyguardManager::class.java)?.isDeviceSecure == true
            throw if (secure) KeyStoreException.Failed() else KeyStoreException.Unavailable()
        }
        return alias.toByteArray()
    }

    override fun publicKey(handle: ByteArray): ByteArray {
        val public = store.getCertificate(String(handle))?.publicKey as? ECPublicKey ?: throw KeyStoreException.Failed()
        return byteArrayOf(4) + fixed32(public.w.affineX) + fixed32(public.w.affineY)
    }

    override fun sign(handle: ByteArray, message: ByteArray, reason: String): ByteArray {
        val key = privateKey(handle)
        return withVerification(key, reason) {
            Signature.getInstance("SHA256withECDSA").run {
                initSign(key)
                update(message)
                sign()
            }
        }
    }

    override fun keyAgreement(handle: ByteArray, peerPublicKey: ByteArray, reason: String): ByteArray {
        if (peerPublicKey.size != 65 || peerPublicKey[0] != 4.toByte()) throw KeyStoreException.Failed()
        val key = privateKey(handle)
        val point = ECPoint(BigInteger(1, peerPublicKey.copyOfRange(1, 33)), BigInteger(1, peerPublicKey.copyOfRange(33, 65)))
        val peer = try {
            KeyFactory.getInstance("EC").generatePublic(ECPublicKeySpec(point, p256))
        } catch (e: Exception) {
            throw KeyStoreException.Failed()
        }
        return withVerification(key, reason) {
            KeyAgreement.getInstance("ECDH", STORE).run {
                init(key)
                doPhase(peer, true)
                generateSecret()
            }
        }
    }

    private fun privateKey(handle: ByteArray): PrivateKey =
        try {
            store.getKey(String(handle), null) as? PrivateKey
        } catch (e: Exception) {
            throw failure(e)
        } ?: throw KeyStoreException.Failed()

    /**
     * 失敗の種類。画面ロックを外した・設定し直したなどで鍵が無効になったときは、やり直しても使えない。
     * 「復旧断片で復旧する」と案内できるように、ふつうの失敗と分けて伝える。
     */
    private fun failure(e: Throwable): KeyStoreException =
        if (generateSequence(e) { it.cause }.take(8).any { it is KeyPermanentlyInvalidatedException }) KeyStoreException.Invalidated()
        else KeyStoreException.Failed()

    private fun fixed32(n: BigInteger): ByteArray {
        val raw = n.toByteArray()
        val out = ByteArray(32)
        val take = minOf(raw.size, 32)
        System.arraycopy(raw, raw.size - take, out, 32 - take, take)
        return out
    }

    /** 本人確認が必要な鍵なら、確認の画面を出してから使う。 */
    private fun withVerification(key: PrivateKey, reason: String, use: () -> ByteArray): ByteArray {
        val needsUser = try {
            KeyFactory.getInstance(key.algorithm, STORE).getKeySpec(key, KeyInfo::class.java).isUserAuthenticationRequired
        } catch (e: Exception) {
            throw failure(e)
        }
        if (needsUser) verifyUser(reason)
        return try {
            use()
        } catch (e: UserNotAuthenticatedException) {
            throw KeyStoreException.Cancelled()
        } catch (e: Exception) {
            throw failure(e)
        }
    }

    /** 指紋・顔・画面ロックの確認を出し、終わるまで待つ。画面のスレッドからは呼ばない。 */
    private fun verifyUser(reason: String) {
        val host = activity?.get()
        if (host == null || Looper.myLooper() == Looper.getMainLooper()) throw KeyStoreException.Failed()
        val done = CountDownLatch(1)
        var ok = false
        host.runOnUiThread {
            try {
                val prompt = BiometricPrompt(
                    host,
                    ContextCompat.getMainExecutor(host),
                    object : BiometricPrompt.AuthenticationCallback() {
                        override fun onAuthenticationSucceeded(result: BiometricPrompt.AuthenticationResult) {
                            ok = true
                            done.countDown()
                        }

                        // 取り消し・回数切れなど。1 回の読み取り失敗（onAuthenticationFailed）では閉じない。
                        override fun onAuthenticationError(code: Int, message: CharSequence) {
                            done.countDown()
                        }
                    },
                )
                prompt.authenticate(
                    BiometricPrompt.PromptInfo.Builder()
                        .setTitle(reason)
                        .setSubtitle("NoHack")
                        .setAllowedAuthenticators(Authenticators.BIOMETRIC_STRONG or Authenticators.DEVICE_CREDENTIAL)
                        .build(),
                )
            } catch (e: Exception) {
                done.countDown()
            }
        }
        done.await()
        if (!ok) throw KeyStoreException.Cancelled()
    }
}
