package com.moontechnica.nohack

import android.app.assist.AssistStructure
import android.text.InputType
import android.view.View
import android.view.autofill.AutofillId

/**
 * 画面の構造から読み取った、ログインの入力欄。
 * `domain` と `scheme` は、入力欄のあるページ（枠）についてブラウザが申告したもの。信用できるブラウザのものだけを入れる。
 * `scheme` は "https" / "http"。ブラウザが申告しなければ null。
 */
class LoginFields(
    val username: AutofillId?,
    val password: AutofillId?,
    val packageName: String,
    val domain: String?,
    val scheme: String? = null,
) {
    val ids: List<AutofillId> get() = listOfNotNull(username, password)
}

/**
 * ページのドメインを信用するブラウザ。
 * どのアプリも「このドメインのページです」と名乗れるので、名乗りを信じるのはブラウザだけにする。
 */
private val BROWSERS = setOf(
    "com.android.chrome", "com.chrome.beta", "com.chrome.dev", "com.chrome.canary", "org.chromium.chrome",
    "org.mozilla.firefox", "org.mozilla.firefox_beta", "org.mozilla.fenix", "org.mozilla.focus",
    "com.brave.browser", "com.microsoft.emmx", "com.sec.android.app.sbrowser", "com.opera.browser",
    "com.vivaldi.browser", "com.duckduckgo.mobile.android", "com.kiwibrowser.browser",
)

/** 見つけた入力欄と、その欄があるページ（枠）。 */
private class Found(val id: AutofillId, val kind: Kind, val domain: String?, val scheme: String?)

fun findLoginFields(structure: AssistStructure): LoginFields? {
    val pkg = structure.activityComponent.packageName
    val found = mutableListOf<Found>()

    // ページのドメインは、入力欄にいちばん近い親のものを使う。ページに埋め込まれた別サイトの枠（iframe）の欄を、
    // 外側のページの欄として扱わないため。
    fun visit(node: AssistStructure.ViewNode, parentDomain: String?, parentScheme: String?) {
        val own = node.webDomain?.takeIf { it.isNotBlank() }?.lowercase()
        val domain = own ?: parentDomain
        // ドメインを申告した枠は、プロトコルもその枠のものにする（親のものを引き継がない）。
        val scheme = if (own != null) node.webScheme?.takeIf { it.isNotBlank() }?.lowercase() else parentScheme
        val id = node.autofillId
        if (id != null && node.autofillType == View.AUTOFILL_TYPE_TEXT && node.visibility == View.VISIBLE) {
            val kind = kindOf(node)
            if (kind != Kind.Other) found += Found(id, kind, domain, scheme)
        }
        for (i in 0 until node.childCount) visit(node.getChildAt(i), domain, scheme)
    }
    for (i in 0 until structure.windowNodeCount) visit(structure.getWindowNodeAt(i).rootViewNode, null, null)

    val at = found.indexOfFirst { it.kind == Kind.Password }
    val password = found.getOrNull(at)
    // ユーザー名の欄は、パスワードの欄と同じページ（枠）にあるものだけ。別のサイトの枠の欄には入れない。
    fun sameFrame(f: Found) = password == null || (f.domain == password.domain && f.scheme == password.scheme)
    val username = if (password != null) {
        val before = found.subList(0, at).filter(::sameFrame)
        // パスワード欄の手前の、ユーザー名らしい欄。なければ手前の最後の文字入力欄、それもなければ後ろのユーザー名らしい欄。
        before.lastOrNull { it.kind == Kind.Username } ?: before.lastOrNull { it.kind == Kind.Text }
            ?: found.drop(at + 1).firstOrNull { it.kind == Kind.Username && sameFrame(it) }
    } else {
        found.lastOrNull { it.kind == Kind.Username }
    }
    // 入力先のページは、パスワードの欄があるページ。
    val form = password ?: username ?: return null
    val trusted = pkg in BROWSERS
    return LoginFields(username?.id, password?.id, pkg, form.domain.takeIf { trusted }, form.scheme.takeIf { trusted })
}

private enum class Kind { Username, Password, Text, Other }

private fun kindOf(node: AssistStructure.ViewNode): Kind {
    val hints = node.autofillHints?.map { it.lowercase() } ?: emptyList()
    if (hints.any { it.contains("password") }) return Kind.Password
    if (hints.any { it == "username" || it.contains("email") }) return Kind.Username
    if (hints.isNotEmpty()) return Kind.Other

    // ブラウザの中のページ。
    val html = node.htmlInfo
    if (html != null) {
        if (html.tag.lowercase() != "input") return Kind.Other
        val attrs = html.attributes?.associate { it.first.lowercase() to (it.second ?: "").lowercase() } ?: emptyMap()
        val auto = attrs["autocomplete"] ?: ""
        return when (attrs["type"] ?: "text") {
            "password" -> Kind.Password
            "email" -> Kind.Username
            "text", "tel", "" -> when {
                auto.contains("one-time-code") -> Kind.Other
                auto.contains("username") || auto.contains("email") -> Kind.Username
                looksLikeUsername(attrs["name"]) || looksLikeUsername(attrs["id"]) -> Kind.Username
                else -> Kind.Text
            }
            else -> Kind.Other
        }
    }

    // ふつうのアプリの入力欄。
    val type = node.inputType
    if (type and InputType.TYPE_MASK_CLASS == InputType.TYPE_CLASS_TEXT) {
        when (type and InputType.TYPE_MASK_VARIATION) {
            InputType.TYPE_TEXT_VARIATION_PASSWORD, InputType.TYPE_TEXT_VARIATION_WEB_PASSWORD,
            InputType.TYPE_TEXT_VARIATION_VISIBLE_PASSWORD -> return Kind.Password
            InputType.TYPE_TEXT_VARIATION_EMAIL_ADDRESS, InputType.TYPE_TEXT_VARIATION_WEB_EMAIL_ADDRESS -> return Kind.Username
        }
        if (looksLikeUsername(node.idEntry) || looksLikeUsername(node.hint)) return Kind.Username
        return if (node.className?.contains("EditText") == true) Kind.Text else Kind.Other
    }
    return Kind.Other
}

private fun looksLikeUsername(text: String?): Boolean {
    val t = text?.lowercase() ?: return false
    return listOf("user", "email", "e-mail", "login", "account", "ユーザー", "メール", "アカウント", "ログイン").any { t.contains(it) }
}

/**
 * 保存してある URL が、開いているページのものか。
 *
 * ホスト名が同じときだけ「このサイトの項目」にする（大文字・小文字と先頭の "www." は区別しない）。
 * サブドメインや親ドメインは、同じサイトとは見なさない（example.com の項目を evil.example.com に出さない）。
 * 暗号化されていないページ（http）は、項目の URL が http のときだけ一致とする。
 * 一致しない項目も選べるが、入れる前に確かめる（AutofillActivity）。
 */
fun matchesSite(itemUrl: String, domain: String, scheme: String?): Boolean {
    val host = hostOf(itemUrl) ?: return false
    if (host != domain.lowercase().removePrefix("www.")) return false
    return !insecure(scheme) || itemUrl.trim().lowercase().startsWith("http://")
}

/** 暗号化されていないページか。ブラウザがプロトコルを申告しないときは、分からないので false。 */
fun insecure(scheme: String?): Boolean = scheme != null && scheme != "https"

private fun hostOf(url: String): String? {
    val t = url.trim().lowercase()
    if (t.isEmpty()) return null
    val rest = t.substringAfter("://", t)
    val host = rest.substringBefore('/').substringBefore('?').substringBefore('#').substringAfterLast('@').substringBefore(':')
    // 「co.jp」のような、サイトを特定できない名前では一致させない。
    return host.removePrefix("www.").takeIf { it.count { c -> c == '.' } >= 1 && it.length > 3 }
}
