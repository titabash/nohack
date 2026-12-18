package com.moontechnica.nohack

import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.async
import kotlinx.coroutines.awaitAll
import kotlinx.coroutines.coroutineScope
import kotlinx.coroutines.sync.Semaphore
import kotlinx.coroutines.sync.withPermit
import kotlinx.coroutines.withContext
import uniffi.mobile_core.Item
import uniffi.mobile_core.MobileVault
import uniffi.mobile_core.iconCandidates
import uniffi.mobile_core.iconHomePage
import uniffi.mobile_core.iconMaxBytes
import java.io.ByteArrayOutputStream
import java.net.URL
import javax.net.ssl.HttpsURLConnection

/**
 * ロゴの無い項目に、そのサイト自身のアイコンを付ける。
 * 取りに行くのはそのサイトだけ（アイコンを配る外部のサービスは使わない）。https だけ。
 * Cookie は送らない（このアプリは CookieHandler を設定しないので、受け取ったものも残らない）。
 * 取ってきたデータはここでは画像として読まず、コア（setIcon）で確かめて PNG に作り直してから保存する。
 */
internal object SiteIcons {
    private const val TIMEOUT_MS = 8_000
    private const val MAX_REDIRECTS = 5
    private const val PARALLEL = 4

    /** このプロセスで一度試したサイト（最上位のページ）。うまくいかなくても、もう一度は取りに行かない。 */
    private val tried = mutableSetOf<String>()

    /**
     * 足りないアイコンを取りに行く。サイトごとにアイコンを保存できたら `stored` を呼ぶ。
     * 施錠されたら、残りはやめる。
     */
    suspend fun fill(vault: MobileVault, items: List<Item>, stored: suspend () -> Unit) {
        val sites = items
            .filter { it.brand == null && it.icon.isEmpty() }
            .mapNotNull { item -> iconHomePage(item.url)?.let { it to item.id } }
            .groupBy({ it.first }, { it.second })
            .filterKeys { synchronized(tried) { tried.add(it) } }
        if (sites.isEmpty()) return
        val gate = Semaphore(PARALLEL)
        coroutineScope {
            sites.map { (home, ids) ->
                async(Dispatchers.IO) {
                    gate.withPermit { if (fetchFor(vault, home, ids)) stored() }
                }
            }.awaitAll()
        }
    }

    /** 1 つのサイトのアイコンを取り、そのサイトの項目に付ける。付けられたら true。 */
    private fun fetchFor(vault: MobileVault, home: String, ids: List<String>): Boolean {
        val max = iconMaxBytes().toInt()
        val page = get(home, max, allowTruncated = true)
        val candidates = if (page != null) iconCandidates(page.url, String(page.body, Charsets.UTF_8)) else iconCandidates(home, "")
        for (url in candidates) {
            val bytes = get(url, max, allowTruncated = false)?.body ?: continue
            val ok = try {
                vault.setIcon(ids.first(), bytes)
            } catch (e: Exception) {
                return false // 施錠されたなど。続けない。
            }
            if (!ok) continue
            for (id in ids.drop(1)) {
                try { vault.setIcon(id, bytes) } catch (e: Exception) { break }
            }
            return true
        }
        return false
    }

    private class Response(val url: String, val body: ByteArray)

    /**
     * https の GET。転送は https のままのときだけ自分でたどる（5 回まで）。
     * 本文は `max` バイトまで。超えたら読むのをやめ、`allowTruncated` でなければ失敗にする。
     */
    private fun get(start: String, max: Int, allowTruncated: Boolean): Response? {
        var url = start
        repeat(MAX_REDIRECTS + 1) {
            val target = runCatching { URL(url) }.getOrNull() ?: return null
            if (target.protocol != "https") return null
            val conn = (target.openConnection() as? HttpsURLConnection) ?: return null
            try {
                conn.instanceFollowRedirects = false
                conn.useCaches = false
                conn.connectTimeout = TIMEOUT_MS
                conn.readTimeout = TIMEOUT_MS
                conn.setRequestProperty("Accept", "text/html,image/*;q=0.9,*/*;q=0.5")
                val code = conn.responseCode
                if (code in 300..399) {
                    val next = conn.getHeaderField("Location") ?: return null
                    url = runCatching { URL(target, next).toString() }.getOrNull() ?: return null
                    return@repeat
                }
                if (code !in 200..299) return null
                val body = read(conn, max, allowTruncated) ?: return null
                return Response(target.toString(), body)
            } catch (e: Exception) {
                return null
            } finally {
                conn.disconnect()
            }
        }
        return null
    }

    private fun read(conn: HttpsURLConnection, max: Int, allowTruncated: Boolean): ByteArray? {
        val length = conn.contentLengthLong
        if (length > max && !allowTruncated) return null
        val out = ByteArrayOutputStream()
        val buffer = ByteArray(16 * 1024)
        conn.inputStream.use { input ->
            while (true) {
                val n = input.read(buffer, 0, minOf(buffer.size, max + 1 - out.size()))
                if (n < 0) break
                out.write(buffer, 0, n)
                if (out.size() > max) {
                    if (!allowTruncated) return null
                    return out.toByteArray().copyOf(max)
                }
            }
        }
        return out.toByteArray()
    }
}
