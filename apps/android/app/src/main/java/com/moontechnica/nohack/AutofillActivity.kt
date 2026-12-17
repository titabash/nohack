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
import androidx.activity.SystemBarStyle
import androidx.activity.enableEdgeToEdge
import androidx.compose.foundation.background
import androidx.compose.foundation.border
import androidx.compose.foundation.clickable
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Box
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.ColumnScope
import androidx.compose.foundation.layout.PaddingValues
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.heightIn
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.size
import androidx.compose.foundation.lazy.LazyColumn
import androidx.compose.foundation.lazy.items
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.verticalScroll
import androidx.compose.material.icons.Icons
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
import androidx.compose.ui.draw.clip
import androidx.compose.ui.platform.LocalDensity
import androidx.compose.ui.platform.LocalWindowInfo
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
        // いつも暗い表示。上下のバーも暗い地に明るいアイコンにそろえる。
        enableEdgeToEdge(SystemBarStyle.dark(android.graphics.Color.TRANSPARENT), SystemBarStyle.dark(android.graphics.Color.TRANSPARENT))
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
        val name = remember(target) { targetName(target) }
        BackHandler { cancel() }
        BottomSheetFrame(onDismiss = { cancel() }) {
            SheetHeader("ログイン情報を選ぶ", if (target.domain != null) "$name に入力します" else "「$name」に入力します") { cancel() }
            when (val now = phase) {
                Phase.Unlocking -> Row(
                    Modifier.fillMaxWidth().padding(horizontal = 20.dp).padding(top = 28.dp, bottom = 44.dp),
                    horizontalArrangement = Arrangement.Center, verticalAlignment = Alignment.CenterVertically,
                ) {
                    CircularProgressIndicator(color = p.accent, strokeWidth = 2.5.dp, modifier = Modifier.size(22.dp))
                    Text("本人確認をしています", Modifier.padding(start = 12.dp), color = p.muted, style = Type.sub)
                }
                is Phase.Message -> Column(
                    Modifier.fillMaxWidth().verticalScroll(rememberScrollState()).padding(horizontal = 20.dp).padding(top = 12.dp, bottom = 20.dp),
                    horizontalAlignment = Alignment.CenterHorizontally,
                ) {
                    IconBadge(Icons.Outlined.Lock, size = 64.dp)
                    Text(now.title, Modifier.padding(top = 14.dp), color = p.text, style = Type.heading, fontWeight = FontWeight.Bold, textAlign = TextAlign.Center)
                    Text(now.text, Modifier.padding(top = 4.dp), color = p.muted, style = Type.sub, textAlign = TextAlign.Center)
                    if (now.retry) {
                        PrimaryButton("ロックを解除", Modifier.padding(top = 20.dp), icon = Icons.Outlined.Fingerprint) { unlock() }
                    } else {
                        SecondaryButton("閉じる", Modifier.padding(top = 20.dp)) { cancel() }
                    }
                }
                is Phase.Pick -> Picker(target, name, now.items)
            }
        }
    }

    @Composable
    private fun ColumnScope.Picker(target: LoginFields, name: String, all: List<Item>) {
        val p = LocalPalette.current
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

        // 項目が少ないうちは、検索の欄を出さずに小さく保つ。
        if (all.size > 4) SearchField(query, { query = it }, Modifier.padding(horizontal = 16.dp).padding(top = 4.dp, bottom = 4.dp))
        // 画面の 6 割までの高さにとどめて、後ろの画面が見えるようにする。
        val maxList = with(LocalDensity.current) { (LocalWindowInfo.current.containerSize.height * 0.56f).toDp() }
        LazyColumn(Modifier.fillMaxWidth().weight(1f, fill = false).heightIn(max = maxList), contentPadding = PaddingValues(bottom = 12.dp)) {
            if (domain != null) {
                item { Header(if (matching.isEmpty()) "このサイトの項目はありません" else "このサイトの項目") }
                items(matching, key = { it.id }) { item -> PickRow(item) { fill(item) } }
                if (others.isNotEmpty()) item { Header("ほかの項目") }
                items(others, key = { it.id }) { item -> PickRow(item) { doubtful = item } }
            } else {
                // アプリは、どのサイトのものか確かめられない。選ぶのは利用者に任せる。
                item { Caution("入力先のアプリは確かめられません。項目をよく確かめて選んでください。") }
                items(others, key = { it.id }) { item -> PickRow(item) { fill(item) } }
            }
            if (shown.isEmpty()) {
                item { Text(if (all.isEmpty()) "まだ項目がありません" else "一致する項目がありません", Modifier.fillMaxWidth().padding(horizontal = 32.dp, vertical = 28.dp), color = p.muted, style = Type.sub, textAlign = TextAlign.Center) }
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
        SectionLabel(text, Modifier.fillMaxWidth().padding(start = 16.dp, end = 20.dp, top = 16.dp, bottom = 6.dp))
    }

    /** 気を付けてほしいことの一言。 */
    @Composable
    private fun Caution(text: String) {
        val p = LocalPalette.current
        Row(
            Modifier.padding(horizontal = 16.dp).padding(top = 6.dp, bottom = 6.dp).fillMaxWidth().clip(RoundedCornerShape(14.dp)).background(p.warn.copy(alpha = 0.12f))
                .border(1.dp, p.warn.copy(alpha = 0.25f), RoundedCornerShape(14.dp)).padding(horizontal = 12.dp, vertical = 10.dp),
            horizontalArrangement = Arrangement.spacedBy(10.dp),
        ) {
            Icon(Icons.Filled.Warning, null, tint = p.warn, modifier = Modifier.padding(top = 1.dp).size(17.dp))
            Text(text, Modifier.weight(1f), color = p.text, style = Type.foot)
        }
    }

    @Composable
    private fun PickRow(item: Item, pick: () -> Unit) {
        val p = LocalPalette.current
        Row(
            Modifier.padding(horizontal = 8.dp).fillMaxWidth().clip(RoundedCornerShape(14.dp)).clickable(role = Role.Button, onClick = pick).heightIn(min = 60.dp)
                .padding(horizontal = 12.dp, vertical = 9.dp),
            verticalAlignment = Alignment.CenterVertically,
        ) {
            LetterAvatar(item.title)
            Column(Modifier.weight(1f).padding(start = 13.dp), verticalArrangement = Arrangement.spacedBy(1.dp)) {
                Text(item.title, color = p.text, style = Type.body, fontWeight = FontWeight.SemiBold, maxLines = 1, overflow = TextOverflow.Ellipsis)
                Text(item.username.ifEmpty { "ユーザー名なし" }, color = p.muted, style = Type.foot, maxLines = 1, overflow = TextOverflow.Ellipsis)
            }
        }
    }
}
