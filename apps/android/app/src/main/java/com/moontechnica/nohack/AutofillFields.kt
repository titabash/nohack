package com.moontechnica.nohack

import android.app.assist.AssistStructure
import android.text.InputType
import android.view.View
import android.view.autofill.AutofillId

/**
 * 画面の構造から読み取った、ログインの入力欄。
 * `domain` はブラウザが申告したページのドメイン。信用できるブラウザのものだけを入れる。
 */
class LoginFields(
    val username: AutofillId?,
    val password: AutofillId?,
    val packageName: String,
    val domain: String?,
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

fun findLoginFields(structure: AssistStructure): LoginFields? {
    val pkg = structure.activityComponent.packageName
    var domain: String? = null
    var username: AutofillId? = null
    var password: AutofillId? = null
    /** パスワード欄の手前にあった、最後の文字入力欄。ユーザー名の欄と見なす。 */
    var lastText: AutofillId? = null

    fun visit(node: AssistStructure.ViewNode) {
        node.webDomain?.takeIf { it.isNotBlank() }?.let { if (domain == null) domain = it }
        val id = node.autofillId
        if (id != null && node.autofillType == View.AUTOFILL_TYPE_TEXT && node.visibility == View.VISIBLE) {
            when (kindOf(node)) {
                Kind.Password -> if (password == null) {
                    password = id
                    if (username == null) username = lastText
                }
                Kind.Username -> if (username == null || password == null) username = id
                Kind.Text -> if (password == null) lastText = id
                Kind.Other -> {}
            }
        }
        for (i in 0 until node.childCount) visit(node.getChildAt(i))
    }
    for (i in 0 until structure.windowNodeCount) visit(structure.getWindowNodeAt(i).rootViewNode)

    if (username == null && password == null) return null
    return LoginFields(username, password, pkg, domain?.takeIf { pkg in BROWSERS }?.lowercase())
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

/** 保存してある URL が、開いているページのドメインと同じサイトのものか。 */
fun matchesDomain(itemUrl: String, domain: String): Boolean {
    val host = hostOf(itemUrl) ?: return false
    val page = domain.lowercase().removePrefix("www.")
    return host == page || host.endsWith(".$page") || page.endsWith(".$host")
}

private fun hostOf(url: String): String? {
    val t = url.trim().lowercase()
    if (t.isEmpty()) return null
    val rest = t.substringAfter("://", t)
    val host = rest.substringBefore('/').substringBefore('?').substringBefore('#').substringAfterLast('@').substringBefore(':')
    // 「co.jp」のような、サイトを特定できない名前では一致させない。
    return host.removePrefix("www.").takeIf { it.count { c -> c == '.' } >= 1 && it.length > 3 }
}
