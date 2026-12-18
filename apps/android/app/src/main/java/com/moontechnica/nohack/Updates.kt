package com.moontechnica.nohack

import android.app.PendingIntent
import android.content.BroadcastReceiver
import android.content.Context
import android.content.Intent
import android.content.pm.PackageInstaller
import android.net.Uri
import android.os.SystemClock
import android.provider.Settings
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.setValue
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.withContext
import org.json.JSONObject
import java.io.File
import java.net.HttpURLConnection
import java.net.URL
import java.security.MessageDigest
import javax.net.ssl.HttpsURLConnection

/**
 * アプリ内の更新。GitHub の Releases の最新版（プレリリースを除く）を確かめ、新しければ APK を取って入れる。
 *
 * - 確かめる先は api.github.com だけ。送るのはふつうの HTTP の要求だけで、Vault の中身や利用者の情報は送らない。
 * - APK は、同じリリースの SHA256SUMS.txt と必ず照らしてから入れる（SHA256SUMS.txt のないリリースは、更新として
 *   扱わない）。入れるときは Android が、いま入っているアプリと同じ鍵で署名されているかを確かめる（違えば入らない）。
 * - 開発中のビルド（版が 0.0.0）では確かめない。
 */
object AppUpdates {
    private const val LATEST = "https://api.github.com/repos/titabash/nohack/releases/latest"
    private const val PREFS = "updates"
    private const val CHECK_EVERY_MS = 12L * 60 * 60 * 1000
    private const val MAX_APK_BYTES = 200L * 1024 * 1024
    const val ACTION_INSTALLED = "com.moontechnica.nohack.UPDATE_STATUS"

    /** 確かめるのに失敗したあと、次に確かめるまでの間（つながらないときに、開くたびに問い合わせない）。 */
    private const val RETRY_AFTER_MS = 15L * 60 * 1000

    data class Update(val version: String, val apkUrl: String, val apkName: String, val sumsUrl: String)

    /** 入れるのに失敗した（Android が断った、など）。案内の札に出す。 */
    var installFailed by mutableStateOf(false)

    /** 最後に確かめるのに失敗した時刻（端末の起動からの経過時間）。 */
    @Volatile
    private var failedAt = 0L

    fun enabled(): Boolean = BuildConfig.VERSION_NAME != "0.0.0"

    /** 前回から時間が経っていれば、確かめる。見つからなければ null。 */
    suspend fun checkIfDue(context: Context): Update? {
        if (!enabled()) return null
        val prefs = context.getSharedPreferences(PREFS, Context.MODE_PRIVATE)
        val last = prefs.getLong("checked_at", 0)
        val now = System.currentTimeMillis()
        fun remembered() = prefs.getString("found", null)?.let { runCatching { parse(JSONObject(it)) }.getOrNull() }?.takeIf { newer(it.version, BuildConfig.VERSION_NAME) }
        if (now - last < CHECK_EVERY_MS) return remembered()
        val elapsed = SystemClock.elapsedRealtime()
        if (failedAt != 0L && elapsed - failedAt < RETRY_AFTER_MS) return remembered()
        val checked = runCatching { check() }
        if (checked.isFailure) {
            // つながらないなど。確かめたことにはしない（前に見つけた更新は残し、少しあとでまた確かめる）。
            failedAt = elapsed
            return remembered()
        }
        failedAt = 0L
        val found = checked.getOrNull()
        prefs.edit().putLong("checked_at", now).putString("found", found?.let { raw -> raw.second.toString() }).apply()
        return found?.first
    }

    private suspend fun check(): Pair<Update, JSONObject>? = withContext(Dispatchers.IO) {
        val json = JSONObject(fetchText(LATEST))
        val update = parse(json) ?: return@withContext null
        if (!newer(update.version, BuildConfig.VERSION_NAME)) return@withContext null
        update to json
    }

    private fun parse(json: JSONObject): Update? {
        val version = json.optString("tag_name").removePrefix("v")
        if (version.isEmpty()) return null
        val assets = json.optJSONArray("assets") ?: return null
        var apk: Pair<String, String>? = null
        var sums: String? = null
        for (i in 0 until assets.length()) {
            val a = assets.getJSONObject(i)
            val name = a.optString("name")
            val url = a.optString("browser_download_url")
            if (!url.startsWith("https://github.com/titabash/nohack/releases/download/")) continue
            if (name.endsWith("-android.apk")) apk = name to url
            if (name == "SHA256SUMS.txt") sums = url
        }
        val (name, url) = apk ?: return null
        // 照らし合わせる SHA256SUMS.txt がないリリースは、入れない。
        return Update(version, url, name, sums ?: return null)
    }

    /** `a` が `b` より新しいか（1.2.3 と 1.2.3-beta.1 の形。プレリリースは同じ版の正式版より古い）。 */
    fun newer(a: String, b: String): Boolean {
        fun split(v: String): Pair<List<Int>, String?> {
            val (core, pre) = v.split("-", limit = 2).let { it[0] to it.getOrNull(1) }
            return core.split(".").map { it.toIntOrNull() ?: 0 }.let { it + List(maxOf(0, 3 - it.size)) { 0 } } to pre
        }
        val (ca, pa) = split(a)
        val (cb, pb) = split(b)
        for (i in 0 until 3) if (ca[i] != cb[i]) return ca[i] > cb[i]
        return when {
            pa == null && pb != null -> true
            pa != null && pb == null -> false
            pa != null && pb != null -> pa > pb
            else -> false
        }
    }

    /** 他のアプリから入れることを許しているか。許していなければ、設定の画面を開く Intent を返す。 */
    fun permissionIntent(context: Context): Intent? =
        if (context.packageManager.canRequestPackageInstalls()) null
        else Intent(Settings.ACTION_MANAGE_UNKNOWN_APP_SOURCES, Uri.parse("package:" + context.packageName))

    /** APK を取り、照らし合わせ、入れる。Android の確認画面が出る。 */
    suspend fun install(context: Context, update: Update): Result<Unit> = withContext(Dispatchers.IO) {
        runCatching {
            val dir = File(context.cacheDir, "updates").apply { mkdirs() }
            dir.listFiles()?.forEach { it.delete() }
            val apk = File(dir, "update.apk")
            installFailed = false
            download(update.apkUrl, apk)
            // 照らし合わせは省かない。SHA256SUMS.txt に APK の行がなければ、入れない。
            val expected = fetchText(update.sumsUrl).lineSequence()
                .map { it.trim().split(Regex("\\s+"), limit = 2) }
                .firstOrNull { it.size == 2 && it[1].removePrefix("*") == update.apkName }?.get(0)
                ?: error("checksum missing")
            check(sha256(apk).equals(expected, ignoreCase = true)) { "checksum mismatch" }
            val installer = context.packageManager.packageInstaller
            val params = PackageInstaller.SessionParams(PackageInstaller.SessionParams.MODE_FULL_INSTALL).apply {
                setAppPackageName(context.packageName)
                setRequireUserAction(PackageInstaller.SessionParams.USER_ACTION_NOT_REQUIRED)
            }
            val id = installer.createSession(params)
            installer.openSession(id).use { session ->
                session.openWrite("base.apk", 0, apk.length()).use { out ->
                    apk.inputStream().use { it.copyTo(out) }
                    session.fsync(out)
                }
                val intent = Intent(context, UpdateStatusReceiver::class.java).setAction(ACTION_INSTALLED)
                val pending = PendingIntent.getBroadcast(context, id, intent, PendingIntent.FLAG_UPDATE_CURRENT or PendingIntent.FLAG_MUTABLE)
                session.commit(pending.intentSender)
            }
            apk.delete()
            Unit
        }
    }

    private fun open(url: String): HttpsURLConnection {
        val conn = URL(url).openConnection() as? HttpsURLConnection ?: error("https only")
        conn.connectTimeout = 15_000
        conn.readTimeout = 30_000
        conn.instanceFollowRedirects = true
        conn.setRequestProperty("Accept", "application/vnd.github+json")
        conn.setRequestProperty("User-Agent", "NoHack-Android")
        return conn
    }

    private fun fetchText(url: String): String {
        val conn = open(url)
        try {
            check(conn.responseCode == HttpURLConnection.HTTP_OK) { "HTTP ${conn.responseCode}" }
            return conn.inputStream.use { it.readBytes().toString(Charsets.UTF_8) }
        } finally {
            conn.disconnect()
        }
    }

    private fun download(url: String, to: File) {
        val conn = open(url)
        try {
            check(conn.responseCode == HttpURLConnection.HTTP_OK) { "HTTP ${conn.responseCode}" }
            check(conn.url.protocol == "https") { "https only" }
            var total = 0L
            conn.inputStream.use { input ->
                to.outputStream().use { out ->
                    val buf = ByteArray(64 * 1024)
                    while (true) {
                        val n = input.read(buf)
                        if (n < 0) break
                        total += n
                        check(total <= MAX_APK_BYTES) { "too large" }
                        out.write(buf, 0, n)
                    }
                }
            }
        } finally {
            conn.disconnect()
        }
    }

    private fun sha256(file: File): String {
        val md = MessageDigest.getInstance("SHA-256")
        file.inputStream().use { input ->
            val buf = ByteArray(64 * 1024)
            while (true) {
                val n = input.read(buf)
                if (n < 0) break
                md.update(buf, 0, n)
            }
        }
        return md.digest().joinToString("") { "%02x".format(it) }
    }
}

/** 入れる途中で、利用者の確認が要るときに、Android の確認画面を出す。入れられなかったときは、案内の札に出す。 */
class UpdateStatusReceiver : BroadcastReceiver() {
    override fun onReceive(context: Context, intent: Intent) {
        if (intent.action != AppUpdates.ACTION_INSTALLED) return
        when (intent.getIntExtra(PackageInstaller.EXTRA_STATUS, PackageInstaller.STATUS_FAILURE)) {
            PackageInstaller.STATUS_PENDING_USER_ACTION -> {
                @Suppress("DEPRECATION")
                val confirm = intent.getParcelableExtra<Intent>(Intent.EXTRA_INTENT) ?: return
                confirm.addFlags(Intent.FLAG_ACTIVITY_NEW_TASK)
                runCatching { context.startActivity(confirm) }.onFailure { AppUpdates.installFailed = true }
            }
            // 入った（このあとアプリは新しい版で起動し直す）。利用者が確認画面で取りやめたときも、失敗とはしない。
            PackageInstaller.STATUS_SUCCESS, PackageInstaller.STATUS_FAILURE_ABORTED -> AppUpdates.installFailed = false
            // 署名が違う・空きが足りないなど。黙って終わらせず、札に「入れられませんでした」と出す。
            else -> AppUpdates.installFailed = true
        }
    }
}
