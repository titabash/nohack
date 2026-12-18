package com.moontechnica.nohack

import android.content.Intent
import androidx.core.net.toUri
import androidx.activity.compose.BackHandler
import androidx.compose.foundation.background
import androidx.compose.foundation.clickable
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Box
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.heightIn
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.safeDrawingPadding
import androidx.compose.foundation.layout.size
import androidx.compose.foundation.lazy.LazyListScope
import androidx.compose.foundation.lazy.items
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.foundation.verticalScroll
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.automirrored.outlined.ArrowBack
import androidx.compose.material.icons.automirrored.outlined.KeyboardArrowRight
import androidx.compose.material.icons.automirrored.outlined.OpenInNew
import androidx.compose.material.icons.outlined.ContentCopy
import androidx.compose.material.icons.outlined.Delete
import androidx.compose.material.icons.outlined.Fingerprint
import androidx.compose.material.icons.outlined.Laptop
import androidx.compose.material.icons.outlined.Visibility
import androidx.compose.material3.CircularProgressIndicator
import androidx.compose.material3.Icon
import androidx.compose.material3.Text
import androidx.compose.runtime.Composable
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.produceState
import androidx.compose.runtime.remember
import androidx.compose.runtime.setValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.draw.clip
import androidx.compose.ui.graphics.vector.ImageVector
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.platform.LocalDensity
import androidx.compose.ui.res.pluralStringResource
import androidx.compose.ui.res.stringResource
import androidx.compose.ui.semantics.Role
import androidx.compose.ui.semantics.contentDescription
import androidx.compose.ui.semantics.semantics
import androidx.compose.ui.text.font.FontFamily
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.text.style.TextAlign
import androidx.compose.ui.text.style.TextOverflow
import androidx.compose.ui.unit.dp
import androidx.compose.ui.unit.sp
import kotlinx.coroutines.delay
import uniffi.mobile_core.Item
import uniffi.mobile_core.ItemForm
import uniffi.mobile_core.PasskeyInfo

/** パソコンと共有の Vault（SharedModel）。秘密の読み込みにはパソコンの協力が要る。 */
internal class SharedEditStore(private val shared: SharedModel) : EditStore {
    override val busy get() = shared.working != null
    override suspend fun load(draft: Draft): List<PasskeyInfo> {
        shared.loadDraft(draft)
        // 共有の項目のパスキーは、ここでは扱わない。
        return emptyList()
    }
    override suspend fun save(id: String?, form: ItemForm) = shared.save(id, form)
    override suspend fun delete(id: String) = shared.delete(id)
    override suspend fun removePasskey(itemId: String, credentialId: ByteArray): List<PasskeyInfo>? = null
}

/** 一覧の中の、パソコンと共有の項目の区画。施錠中は、開くための 1 行だけを出す。 */
internal fun LazyListScope.sharedSection(model: AppModel, shared: SharedModel, filtered: List<Item>, searching: Boolean) {
    item(key = "shared-label") {
        Row(Modifier.fillMaxWidth().heightIn(min = 48.dp).padding(start = 12.dp, top = 12.dp), verticalAlignment = Alignment.CenterVertically) {
            SectionLabel(
                if (shared.unlocked) stringResource(R.string.shared_section_count, if (searching) filtered.size else shared.items.size) else stringResource(R.string.shared_section),
                Modifier.weight(1f),
            )
            if (shared.unlocked) {
                val addLabel = stringResource(R.string.shared_add_desc)
                LinkButton(stringResource(R.string.shared_add), Modifier.semantics { contentDescription = addLabel }, color = LocalPalette.current.accent) { shared.startDraft(null) }
            }
        }
    }
    if (!shared.unlocked) {
        item(key = "shared-unlock") { SharedUnlockRow(shared) }
        return
    }
    items(filtered, key = { "shared-" + it.id }) { item ->
        val usernameLabel = stringResource(R.string.label_username)
        val passwordLabel = stringResource(R.string.label_password)
        val codeLabel = stringResource(R.string.label_2fa_code)
        ItemRow(
            item, open = { shared.open(item) },
            copyUsername = { model.copy(item.username, usernameLabel, 60) },
            copyPassword = { shared.copyPassword(item.id) { model.copy(it, passwordLabel) } },
            copyCode = { shared.fetchCode(item.id) { model.copy(it.code, codeLabel, 30) } },
            working = shared.working?.substringAfter(':') == item.id,
        )
    }
    if (filtered.isEmpty() && !searching) {
        item(key = "shared-empty") {
            Text(
                stringResource(R.string.shared_empty), Modifier.fillMaxWidth().padding(horizontal = 16.dp, vertical = 12.dp),
                color = LocalPalette.current.muted, style = Type.foot,
            )
        }
    }
}

/** 共有の Vault を開く 1 行。一覧の行と同じ形にする。 */
@Composable
private fun SharedUnlockRow(shared: SharedModel) {
    val p = LocalPalette.current
    Column {
        Row(
            Modifier.fillMaxWidth().clip(RoundedCornerShape(14.dp)).clickable(enabled = !shared.busy, role = Role.Button) { shared.unlock() }
                .heightIn(min = 64.dp).padding(start = 12.dp, end = 4.dp, top = 9.dp, bottom = 9.dp),
            verticalAlignment = Alignment.CenterVertically,
        ) {
            Box(Modifier.size(40.dp).clip(RoundedCornerShape(11.dp)).background(p.brandSoft), contentAlignment = Alignment.Center) {
                Icon(Icons.Outlined.Fingerprint, null, tint = p.accent, modifier = Modifier.size(22.dp))
            }
            Column(Modifier.weight(1f).padding(start = 13.dp, end = 8.dp), verticalArrangement = Arrangement.spacedBy(1.dp)) {
                Text(stringResource(R.string.shared_unlock_title), color = p.text, style = Type.body, fontWeight = FontWeight.SemiBold)
                Text(
                    stringResource(if (shared.busy) R.string.waiting_verification else R.string.shared_unlock_text),
                    color = p.muted, style = Type.foot,
                )
            }
            if (shared.busy) {
                CircularProgressIndicator(Modifier.padding(end = 12.dp).size(20.dp), color = p.muted, strokeWidth = 2.dp)
            } else {
                Icon(Icons.AutoMirrored.Outlined.KeyboardArrowRight, null, tint = p.muted, modifier = Modifier.padding(end = 8.dp).size(22.dp))
            }
        }
        shared.message?.let { Text(it, Modifier.padding(horizontal = 16.dp, vertical = 4.dp), color = p.danger, style = Type.foot) }
    }
}

/** パソコンと共有の項目の詳細。コピーと 2FA、サイトを開く、編集・削除。 */
@Composable
internal fun SharedDetailScreen(model: AppModel, shared: SharedModel, item: Item) {
    val p = LocalPalette.current
    val context = LocalContext.current
    val haptics = rememberHaptics()
    var confirmDelete by remember { mutableStateOf(false) }
    val usernameLabel = stringResource(R.string.label_username)
    val passwordLabel = stringResource(R.string.label_password)
    val busy = shared.working != null
    BackHandler { shared.close() }

    Column(Modifier.fillMaxSize().topGlow(300.dp, 0.5f).safeDrawingPadding()) {
        TopBar(
            "",
            leading = { BarButton(Icons.AutoMirrored.Outlined.ArrowBack, stringResource(R.string.back)) { shared.close() } },
            trailing = { LinkButton(stringResource(R.string.edit), color = p.accent, enabled = !busy) { shared.startDraft(item) } },
        )
        Column(
            Modifier.weight(1f).verticalScroll(rememberScrollState()).padding(horizontal = 16.dp).padding(top = 4.dp, bottom = 48.dp),
            verticalArrangement = Arrangement.spacedBy(22.dp),
        ) {
            // 見出し: ロゴ・題名・サイト・共有の札。
            Column(Modifier.fillMaxWidth(), horizontalAlignment = Alignment.CenterHorizontally, verticalArrangement = Arrangement.spacedBy(8.dp)) {
                ItemMark(item.title, item.brand, item.icon, size = 64.dp)
                Text(
                    item.title, Modifier.padding(top = 6.dp), color = p.text, fontSize = 22.sp, lineHeight = 30.sp, fontWeight = FontWeight.Bold,
                    textAlign = TextAlign.Center, maxLines = 3, overflow = TextOverflow.Ellipsis,
                )
                StatusChip(Icons.Outlined.Laptop, stringResource(R.string.shared_section))
            }

            Group {
                // ユーザー名
                SecretRow(
                    usernameLabel, item.username.ifEmpty { stringResource(R.string.no_username) }, muted = item.username.isEmpty(),
                    action = stringResource(R.string.copy_username).takeIf { item.username.isNotEmpty() },
                ) { haptics.tick(); model.copy(item.username, usernameLabel, 60) }
                Line()
                // パスワード（押すとパソコンに頼んで開き、コピーする）
                val passwordKey = "password:${item.id}"
                SecretRow(
                    passwordLabel, "••••••••••", mono = true, action = stringResource(R.string.copy_password),
                    working = shared.working == passwordKey, enabled = !busy,
                ) { haptics.tick(); shared.copyPassword(item.id) { model.copy(it, passwordLabel) } }
                FailureText(shared, passwordKey)
                if (item.hasTotp) {
                    Line()
                    SharedCodeRow(model, shared, item)
                }
            }

            if (item.url.isNotBlank()) {
                Group(stringResource(R.string.field_url)) {
                    DomainText(item.url, Modifier.padding(horizontal = 14.dp, vertical = 12.dp))
                    Line()
                    Action(stringResource(R.string.shared_open_site), Icons.AutoMirrored.Outlined.OpenInNew) {
                        val target = if (item.url.contains("://")) item.url else "https://" + item.url
                        try { context.startActivity(Intent(Intent.ACTION_VIEW, target.toUri())) } catch (e: Exception) { }
                    }
                }
            }

            Text(stringResource(R.string.shared_detail_note), Modifier.padding(horizontal = 6.dp), color = p.faint, style = Type.foot)
            Column(verticalArrangement = Arrangement.spacedBy(4.dp)) {
                SecondaryButton(stringResource(R.string.delete_item), danger = true, icon = Icons.Outlined.Delete, enabled = !busy) { confirmDelete = true }
                FailureText(shared, "delete:${item.id}")
            }
        }
    }

    if (confirmDelete) {
        Confirm(stringResource(R.string.confirm_delete_item), stringResource(R.string.shared_delete_text), stringResource(R.string.delete), { confirmDelete = false }) {
            shared.deleteLater(item.id)
        }
    }
}

/** 枠の中の 1 行。名前と値、右にコピーのボタン（頼んでいる間は回る輪）。行を押してもコピーする。 */
@Composable
private fun SecretRow(
    label: String, value: String, muted: Boolean = false, mono: Boolean = false, action: String?,
    working: Boolean = false, enabled: Boolean = true, icon: ImageVector = Icons.Outlined.ContentCopy, onClick: () -> Unit,
) {
    val p = LocalPalette.current
    val clickable = action != null && enabled && !working
    Row(
        Modifier.fillMaxWidth()
            .then(if (action != null) Modifier.clickable(enabled = clickable, onClickLabel = action, role = Role.Button, onClick = onClick) else Modifier)
            .heightIn(min = 60.dp).padding(start = 14.dp, end = 2.dp),
        verticalAlignment = Alignment.CenterVertically,
    ) {
        Column(Modifier.weight(1f).padding(vertical = 9.dp), verticalArrangement = Arrangement.spacedBy(1.dp)) {
            Text(label, color = p.faint, fontSize = 12.5.sp, lineHeight = 17.sp, fontWeight = FontWeight.Medium)
            Text(
                value, color = if (muted) p.muted else p.text, style = Type.body,
                fontFamily = if (mono) FontFamily.Monospace else FontFamily.Default, maxLines = 2, overflow = TextOverflow.Ellipsis,
            )
            if (working) Text(stringResource(R.string.shared_asking), color = p.muted, style = Type.foot)
        }
        when {
            working -> Box(Modifier.size(48.dp), contentAlignment = Alignment.Center) {
                CircularProgressIndicator(Modifier.size(20.dp), color = p.accent, strokeWidth = 2.dp)
            }
            action != null -> Box(Modifier.size(48.dp), contentAlignment = Alignment.Center) {
                Icon(icon, null, tint = if (enabled) p.muted else p.faint, modifier = Modifier.size(20.dp))
            }
        }
    }
}

/** その操作が失敗したときの、コアの文言。 */
@Composable
private fun FailureText(shared: SharedModel, key: String) {
    val text = shared.failure?.takeIf { it.key == key }?.text ?: return
    Text(text, Modifier.fillMaxWidth().padding(horizontal = 14.dp).padding(bottom = 12.dp), color = LocalPalette.current.danger, style = Type.foot)
}

/** 確認コード（2FA）。押すとパソコンに頼んでコードを受け取り、残り時間の間だけ出す。コードを押すとコピーする。 */
@Composable
private fun SharedCodeRow(model: AppModel, shared: SharedModel, item: Item) {
    val p = LocalPalette.current
    val haptics = rememberHaptics()
    val key = "totp:${item.id}"
    val codeLabel = stringResource(R.string.label_2fa_code)
    val shown = shared.code?.takeIf { it.id == item.id }
    val left by produceState(shown?.secondsLeft() ?: 0, shown) {
        val c = shown ?: return@produceState
        while (true) {
            value = c.secondsLeft()
            if (value <= 0) {
                shared.dropCode()
                break
            }
            delay(1000)
        }
    }
    if (shown != null && left > 0) {
        val code = shown.code.code
        val half = code.length / 2
        val description = pluralStringResource(R.plurals.totp_a11y, left, code, left)
        Row(
            Modifier.fillMaxWidth().clickable(role = Role.Button) { haptics.tick(); model.copy(code, codeLabel, 30) }
                .padding(horizontal = 14.dp, vertical = 12.dp).semantics(mergeDescendants = true) { contentDescription = description },
            verticalAlignment = Alignment.CenterVertically,
        ) {
            Column(Modifier.weight(1f), verticalArrangement = Arrangement.spacedBy(1.dp)) {
                Text(codeLabel, color = p.faint, fontSize = 12.5.sp, lineHeight = 17.sp, fontWeight = FontWeight.Medium)
                Text(
                    code.take(half) + " " + code.drop(half), color = if (left <= 5) p.danger else p.text,
                    fontSize = with(LocalDensity.current) { 28.dp.toSp() }, fontWeight = FontWeight.SemiBold, fontFamily = FontFamily.Monospace, maxLines = 1, softWrap = false,
                )
            }
            Text(stringResource(R.string.shared_code_left, left), color = if (left <= 5) p.danger else p.muted, style = Type.foot)
        }
    } else {
        SecretRow(
            codeLabel, stringResource(R.string.shared_show_code), action = stringResource(R.string.shared_show_code),
            working = shared.working == key, enabled = shared.working == null, icon = Icons.Outlined.Visibility,
        ) { haptics.tick(); shared.fetchCode(item.id) }
    }
    FailureText(shared, key)
}
