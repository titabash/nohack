package com.moontechnica.nohack

import android.app.assist.AssistStructure
import android.content.Intent
import android.os.Build
import android.os.Bundle
import android.service.autofill.Dataset
import android.view.WindowManager
import android.view.autofill.AutofillManager
import android.view.autofill.AutofillValue
import androidx.activity.compose.BackHandler
import androidx.activity.compose.setContent
import androidx.activity.enableEdgeToEdge
import androidx.compose.foundation.background
import androidx.compose.foundation.clickable
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Box
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.height
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.safeDrawingPadding
import androidx.compose.foundation.layout.size
import androidx.compose.foundation.layout.widthIn
import androidx.compose.foundation.lazy.LazyColumn
import androidx.compose.foundation.lazy.items
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.foundation.text.BasicTextField
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.outlined.Fingerprint
import androidx.compose.material.icons.outlined.Lock
import androidx.compose.material.icons.outlined.Search
import androidx.compose.material3.CircularProgressIndicator
import androidx.compose.material3.HorizontalDivider
import androidx.compose.material3.Icon
import androidx.compose.material3.Text
import androidx.compose.runtime.Composable
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.setValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.draw.clip
import androidx.compose.ui.graphics.SolidColor
import androidx.compose.ui.semantics.Role
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.text.style.TextAlign
import androidx.compose.ui.text.style.TextOverflow
import androidx.compose.ui.unit.dp
import androidx.fragment.app.FragmentActivity
import androidx.lifecycle.lifecycleScope
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.launch
import kotlinx.coroutines.withContext
import uniffi.mobile_core.Item
import uniffi.mobile_core.MobileException
import uniffi.mobile_core.MobileVault
import java.lang.ref.WeakReference

/**
 * 自動入力の「NoHack で入力」を押したあとの画面。
 * 本人確認をして Vault を開き、選んだ項目のユーザー名とパスワードだけを、入力先の画面へ返す。
 */
class AutofillActivity : FragmentActivity() {
    private sealed interface Phase {
        data object Unlocking : Phase
        data class Pick(val items: List<Item>) : Phase
        data class Message(val title: String, val text: String, val retry: Boolean) : Phase
    }

    private var phase by mutableStateOf<Phase>(Phase.Unlocking)
    private var fields: LoginFields? = null
    private var vault: MobileVault? = null
    private var started = false
    private var busy = false

    override fun onCreate(savedInstanceState: Bundle?) {
        super.onCreate(savedInstanceState)
        enableEdgeToEdge()
        if (!BuildConfig.DEBUG) {
            window.setFlags(WindowManager.LayoutParams.FLAG_SECURE, WindowManager.LayoutParams.FLAG_SECURE)
        }
        @Suppress("DEPRECATION")
        val structure: AssistStructure? =
            if (Build.VERSION.SDK_INT >= 33) intent.getParcelableExtra(AutofillManager.EXTRA_ASSIST_STRUCTURE, AssistStructure::class.java)
            else intent.getParcelableExtra(AutofillManager.EXTRA_ASSIST_STRUCTURE)
        fields = structure?.let { findLoginFields(it) }
        if (fields == null) return cancel()
        setContent { NoHackTheme { Content() } }
    }

    override fun onStart() {
        super.onStart()
        KeystoreKeys.activity = WeakReference(this)
        if (!started) {
            started = true
            unlock()
        }
    }

    override fun onDestroy() {
        super.onDestroy()
        vault?.lock()
    }

    private fun cancel() {
        setResult(RESULT_CANCELED)
        finish()
    }

    private fun unlock() {
        if (busy) return
        busy = true
        phase = Phase.Unlocking
        lifecycleScope.launch {
            phase = try {
                withContext(Dispatchers.IO) {
                    val v = vault ?: MobileVault(dataDir(application).path).also { vault = it }
                    if (!v.status().exists) {
                        Phase.Message("Vault がまだありません", "先に NoHack アプリを開いて、Vault を作ってください。", retry = false)
                    } else {
                        v.unlock()
                        Phase.Pick(v.list())
                    }
                }
            } catch (e: MobileException.Cancelled) {
                Phase.Message("ロックされています", "入力するには、本人確認が必要です。", retry = true)
            } catch (e: MobileException.Failed) {
                Phase.Message("開けませんでした", e.detail, retry = true)
            } catch (e: Exception) {
                Phase.Message("開けませんでした", "もう一度お試しください。", retry = true)
            }
            busy = false
        }
    }

    /** 選んだ項目を、入力先の画面へ返す。 */
    private fun fill(item: Item) {
        val target = fields ?: return cancel()
        val v = vault ?: return cancel()
        if (busy) return
        busy = true
        lifecycleScope.launch {
            val password = try {
                withContext(Dispatchers.IO) { v.reveal(item.id).password }
            } catch (e: Exception) {
                busy = false
                phase = Phase.Message("取り出せませんでした", "もう一度お試しください。", retry = true)
                return@launch
            }
            v.lock()
            @Suppress("DEPRECATION")
            val dataset = Dataset.Builder(NoHackAutofillService.row(this@AutofillActivity, item.title)).apply {
                target.username?.let { if (item.username.isNotEmpty()) setValue(it, AutofillValue.forText(item.username)) }
                target.password?.let { setValue(it, AutofillValue.forText(password)) }
            }
            val built = try {
                dataset.build()
            } catch (e: IllegalStateException) {
                // 入れられる欄が 1 つもなかった（ユーザー名の欄だけで、ユーザー名が空など）。
                return@launch cancel()
            }
            setResult(RESULT_OK, Intent().putExtra(AutofillManager.EXTRA_AUTHENTICATION_RESULT, built))
            finish()
        }
    }

    /** 入力先の呼び名。ブラウザならページのドメイン、アプリならアプリの名前。 */
    private fun targetName(target: LoginFields): String =
        target.domain ?: try {
            packageManager.getApplicationLabel(packageManager.getApplicationInfo(target.packageName, 0)).toString()
        } catch (e: Exception) {
            target.packageName
        }

    @Composable
    private fun Content() {
        val p = LocalPalette.current
        val target = fields ?: return
        BackHandler { cancel() }
        Column(Modifier.fillMaxSize().background(p.bg).safeDrawingPadding()) {
            TopBar("ログイン情報を選ぶ", trailing = { LinkButton("キャンセル") { cancel() } })
            when (val now = phase) {
                Phase.Unlocking -> Centered {
                    CircularProgressIndicator(color = p.accent, strokeWidth = 3.dp, modifier = Modifier.size(28.dp))
                    Text("本人確認をしています", Modifier.padding(top = 18.dp), color = p.muted, style = Type.sub)
                }
                is Phase.Message -> Centered {
                    IconBadge(Icons.Outlined.Lock)
                    Text(now.title, Modifier.padding(top = 20.dp), color = p.text, style = Type.heading)
                    Text(now.text, Modifier.padding(top = 6.dp, start = 32.dp, end = 32.dp), color = p.muted, style = Type.sub, textAlign = TextAlign.Center)
                    if (now.retry) {
                        PrimaryButton("ロックを解除", Modifier.padding(top = 24.dp).widthIn(max = 240.dp), icon = Icons.Outlined.Fingerprint) { unlock() }
                    }
                }
                is Phase.Pick -> Picker(target, now.items)
            }
        }
    }

    @Composable
    private fun Centered(content: @Composable () -> Unit) {
        Column(Modifier.fillMaxSize().padding(bottom = 72.dp), horizontalAlignment = Alignment.CenterHorizontally, verticalArrangement = Arrangement.Center) { content() }
    }

    @Composable
    private fun Picker(target: LoginFields, all: List<Item>) {
        val p = LocalPalette.current
        val name = remember(target) { targetName(target) }
        var query by remember { mutableStateOf("") }
        /** ページのドメインと合わない項目を選んだとき、入れる前に確かめる。 */
        var doubtful by remember { mutableStateOf<Item?>(null) }

        val shown = remember(query, all) {
            val q = query.trim().lowercase()
            if (q.isEmpty()) all
            else all.filter { it.title.lowercase().contains(q) || it.username.lowercase().contains(q) || it.url.lowercase().contains(q) }
        }
        val domain = target.domain
        val matching = remember(shown, domain) { if (domain == null) emptyList() else shown.filter { matchesDomain(it.url, domain) } }
        val others = remember(shown, matching) { shown - matching.toSet() }

        Text(
            if (domain != null) "$name に入力します。" else "「$name」に入力します。",
            Modifier.padding(horizontal = 20.dp), color = p.muted, style = Type.sub,
        )
        Row(
            Modifier.padding(horizontal = 16.dp).padding(top = 12.dp, bottom = 4.dp).fillMaxWidth().height(44.dp)
                .clip(RoundedCornerShape(12.dp)).background(p.fill).padding(horizontal = 12.dp),
            verticalAlignment = Alignment.CenterVertically,
        ) {
            Icon(Icons.Outlined.Search, null, tint = p.muted, modifier = Modifier.size(20.dp))
            Box(Modifier.weight(1f).padding(start = 8.dp)) {
                if (query.isEmpty()) Text("検索", color = p.muted, style = Type.body)
                BasicTextField(query, { query = it }, Modifier.fillMaxWidth(), singleLine = true, textStyle = Type.body.copy(color = p.text), cursorBrush = SolidColor(p.accent))
            }
        }
        LazyColumn(Modifier.fillMaxSize()) {
            if (domain != null) {
                item { Header(if (matching.isEmpty()) "このサイトの項目はありません" else "このサイトの項目") }
                items(matching, key = { it.id }) { item -> PickRow(item) { fill(item) } }
                if (others.isNotEmpty()) item { Header("ほかの項目") }
                items(others, key = { it.id }) { item -> PickRow(item) { doubtful = item } }
            } else {
                // アプリは、どのサイトのものか確かめられない。選ぶのは利用者に任せる。
                item { Header("入力先のアプリは確かめられません。項目をよく確かめて選んでください。") }
                items(others, key = { it.id }) { item -> PickRow(item) { fill(item) } }
            }
            if (shown.isEmpty()) {
                item { Text(if (all.isEmpty()) "まだ項目がありません" else "一致する項目がありません", Modifier.fillMaxWidth().padding(40.dp), color = p.muted, style = Type.sub, textAlign = TextAlign.Center) }
            }
        }

        doubtful?.let { item ->
            Confirm(
                title = "このサイトの項目ではありません",
                text = "「${item.title}」は、$name のものとして保存されていません。偽のページでないか確かめてください。",
                action = "入力する",
                dismiss = { doubtful = null },
            ) { fill(item) }
        }
    }

    @Composable
    private fun Header(text: String) {
        Text(text, Modifier.fillMaxWidth().padding(start = 20.dp, end = 20.dp, top = 16.dp, bottom = 6.dp), color = LocalPalette.current.muted, style = Type.foot, fontWeight = FontWeight.SemiBold)
    }

    @Composable
    private fun PickRow(item: Item, pick: () -> Unit) {
        val p = LocalPalette.current
        Row(
            Modifier.fillMaxWidth().clickable(role = Role.Button, onClick = pick).padding(horizontal = 16.dp, vertical = 10.dp),
            verticalAlignment = Alignment.CenterVertically,
        ) {
            LetterAvatar(item.title)
            Column(Modifier.weight(1f).padding(start = 12.dp), verticalArrangement = Arrangement.spacedBy(1.dp)) {
                Text(item.title, color = p.text, style = Type.body, fontWeight = FontWeight.SemiBold, maxLines = 1, overflow = TextOverflow.Ellipsis)
                Text(item.username.ifEmpty { "ユーザー名なし" }, color = p.muted, style = Type.foot, maxLines = 1, overflow = TextOverflow.Ellipsis)
            }
        }
        HorizontalDivider(Modifier.padding(start = 68.dp), color = p.line)
    }
}
