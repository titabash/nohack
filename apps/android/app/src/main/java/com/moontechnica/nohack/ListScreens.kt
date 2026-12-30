package com.moontechnica.nohack

import androidx.compose.material.icons.outlined.Download
import android.content.ClipboardManager
import android.net.Uri
import androidx.activity.compose.BackHandler
import androidx.compose.foundation.Canvas
import androidx.compose.foundation.ExperimentalFoundationApi
import androidx.compose.foundation.background
import androidx.compose.foundation.border
import androidx.compose.foundation.clickable
import androidx.compose.foundation.combinedClickable
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.ExperimentalLayoutApi
import androidx.compose.foundation.layout.FlowRow
import androidx.compose.foundation.layout.Box
import androidx.compose.foundation.layout.PaddingValues
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.Spacer
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.height
import androidx.compose.foundation.layout.heightIn
import androidx.compose.foundation.layout.imePadding
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.safeDrawingPadding
import androidx.compose.foundation.layout.size
import androidx.compose.foundation.layout.width
import androidx.compose.foundation.layout.widthIn
import androidx.compose.foundation.lazy.LazyColumn
import androidx.compose.foundation.lazy.itemsIndexed
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.shape.CircleShape
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.foundation.text.BasicTextField
import androidx.compose.foundation.text.KeyboardOptions
import androidx.compose.foundation.verticalScroll
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.filled.Key
import androidx.compose.material.icons.automirrored.outlined.KeyboardArrowRight
import androidx.compose.material.icons.filled.Warning
import androidx.compose.material.icons.outlined.Add
import androidx.compose.material.icons.outlined.ContentPaste
import androidx.compose.material.icons.outlined.Delete
import androidx.compose.material.icons.outlined.Key
import androidx.compose.material.icons.outlined.Keyboard
import androidx.compose.material.icons.outlined.Laptop
import androidx.compose.material.icons.outlined.Lock
import androidx.compose.material.icons.outlined.MoreVert
import androidx.compose.material.icons.outlined.FileOpen
import androidx.compose.material.icons.outlined.Pin
import androidx.compose.material.icons.outlined.QrCodeScanner
import androidx.compose.material.icons.outlined.Search
import androidx.compose.material.icons.outlined.Shield
import androidx.compose.material.icons.outlined.Visibility
import androidx.compose.material.icons.outlined.VisibilityOff
import androidx.compose.material3.AlertDialog
import androidx.compose.material3.CircularProgressIndicator
import androidx.compose.material3.DropdownMenu
import androidx.compose.material3.DropdownMenuItem
import androidx.compose.material3.HorizontalDivider
import androidx.compose.material3.Icon
import androidx.compose.material3.Text
import androidx.compose.material3.TextButton
import androidx.compose.runtime.Composable
import androidx.compose.runtime.LaunchedEffect
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.produceState
import androidx.compose.runtime.remember
import androidx.compose.runtime.rememberCoroutineScope
import androidx.compose.runtime.setValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.draw.clip
import androidx.compose.ui.geometry.Offset
import androidx.compose.ui.geometry.Size
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.graphics.SolidColor
import androidx.compose.ui.graphics.StrokeCap
import androidx.compose.ui.graphics.drawscope.Stroke
import androidx.compose.ui.graphics.vector.ImageVector
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.platform.LocalDensity
import androidx.compose.ui.res.pluralStringResource
import androidx.compose.ui.res.stringResource
import androidx.compose.ui.semantics.Role
import androidx.compose.ui.semantics.contentDescription
import androidx.compose.ui.semantics.heading
import androidx.compose.ui.semantics.semantics
import androidx.compose.ui.text.font.FontFamily
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.text.input.KeyboardCapitalization
import androidx.compose.ui.text.input.KeyboardType
import androidx.compose.ui.text.input.PasswordVisualTransformation
import androidx.compose.ui.text.input.VisualTransformation
import androidx.compose.ui.text.style.TextAlign
import androidx.compose.ui.text.style.TextOverflow
import androidx.compose.ui.unit.dp
import androidx.compose.ui.unit.sp
import kotlinx.coroutines.delay
import kotlinx.coroutines.launch
import uniffi.mobile_core.Item
import uniffi.mobile_core.ItemForm
import uniffi.mobile_core.PasskeyInfo
import uniffi.mobile_core.PastValue
import uniffi.mobile_core.TotpCode
import uniffi.mobile_core.totpPreview

/** 自動入力の提供元が NoHack になっていないとき、設定へ案内する。 */
@Composable
private fun AutofillSetupCard() {
    val p = LocalPalette.current
    val context = LocalContext.current
    val manager = remember { context.getSystemService(android.view.autofill.AutofillManager::class.java) }
    var enabled by remember { mutableStateOf(true) }
    var resumed by remember { mutableStateOf(0) }
    // 設定から戻ってきたときに、確かめ直す。
    androidx.lifecycle.compose.LifecycleResumeEffect(Unit) {
        resumed++
        onPauseOrDispose { }
    }
    // 起動した直後は、OS が「有効でない」と返すことがある。少し待って確かめ直し、
    // それでも有効でないときだけ案内を出す（有効なのに一瞬出るのを防ぐ）。
    LaunchedEffect(resumed) {
        fun check() = manager == null || !manager.isAutofillSupported || manager.hasEnabledAutofillServices()
        if (check()) {
            enabled = true
            return@LaunchedEffect
        }
        kotlinx.coroutines.delay(700)
        enabled = check()
    }
    if (enabled) return
    val shape = RoundedCornerShape(14.dp)
    Row(
        Modifier.padding(horizontal = 20.dp).padding(top = 8.dp).fillMaxWidth().clip(shape).background(p.surface).border(1.dp, p.line, shape)
            .clickable(role = Role.Button) {
                val open = android.content.Intent(android.provider.Settings.ACTION_REQUEST_SET_AUTOFILL_SERVICE, android.net.Uri.parse("package:" + context.packageName))
                try { context.startActivity(open) } catch (e: Exception) { }
            }
            .padding(horizontal = 14.dp, vertical = 12.dp),
        verticalAlignment = Alignment.CenterVertically,
    ) {
        Box(Modifier.size(36.dp).clip(RoundedCornerShape(10.dp)).background(p.brandSoft), contentAlignment = Alignment.Center) {
            Icon(Icons.Outlined.Key, null, tint = p.accent, modifier = Modifier.size(20.dp))
        }
        Column(Modifier.weight(1f).padding(horizontal = 12.dp), verticalArrangement = Arrangement.spacedBy(1.dp)) {
            Text(stringResource(R.string.autofill_setup_title), color = p.text, style = Type.sub, fontWeight = FontWeight.SemiBold)
            Text(stringResource(R.string.autofill_setup_text), color = p.muted, style = Type.foot)
        }
        Icon(Icons.AutoMirrored.Outlined.KeyboardArrowRight, null, tint = p.muted, modifier = Modifier.size(22.dp))
    }
}

/** 復旧に使うデータを預け切れていないときの知らせ。押すと、預け先がそろったかを確かめ直す。利用者が保存するものはない。 */
@Composable
private fun RecoveryCard(model: AppModel) {
    val p = LocalPalette.current
    val shape = RoundedCornerShape(14.dp)
    Row(
        Modifier.padding(horizontal = 20.dp).padding(top = 8.dp).fillMaxWidth().clip(shape).background(p.warn.copy(alpha = 0.12f)).border(1.dp, p.warn.copy(alpha = 0.25f), shape)
            .clickable(enabled = !model.busy, role = Role.Button) { model.retryRecovery() }
            .padding(horizontal = 14.dp, vertical = 12.dp),
        verticalAlignment = Alignment.CenterVertically,
    ) {
        Box(Modifier.size(36.dp).clip(RoundedCornerShape(10.dp)).background(p.warn.copy(alpha = 0.12f)), contentAlignment = Alignment.Center) {
            Icon(Icons.Filled.Warning, null, tint = p.warn, modifier = Modifier.size(20.dp))
        }
        Column(Modifier.weight(1f).padding(horizontal = 12.dp), verticalArrangement = Arrangement.spacedBy(1.dp)) {
            Text(stringResource(R.string.recovery_pending_title), color = p.warn, style = Type.sub, fontWeight = FontWeight.SemiBold)
            Text(stringResource(R.string.recovery_pending_text), color = p.muted, style = Type.foot)
        }
        Icon(Icons.AutoMirrored.Outlined.KeyboardArrowRight, null, tint = p.muted, modifier = Modifier.size(22.dp))
    }
}

/** 新しい版があれば、更新の案内を出す。押すと APK を取って、Android の確認画面を出す。 */
@Composable
private fun UpdateCard() {
    val p = LocalPalette.current
    val context = LocalContext.current
    val scope = androidx.compose.runtime.rememberCoroutineScope()
    var update by remember { mutableStateOf<AppUpdates.Update?>(null) }
    var busy by remember { mutableStateOf(false) }
    var failed by remember { mutableStateOf(false) }
    LaunchedEffect(Unit) { update = AppUpdates.checkIfDue(context) }
    val found = update ?: return
    val shape = RoundedCornerShape(14.dp)
    Row(
        Modifier.padding(horizontal = 20.dp).padding(top = 8.dp).fillMaxWidth().clip(shape).background(p.brandSoft)
            .clickable(enabled = !busy, role = Role.Button) {
                AppUpdates.permissionIntent(context)?.let { open ->
                    try { context.startActivity(open) } catch (e: Exception) { }
                    return@clickable
                }
                busy = true
                failed = false
                scope.launch {
                    failed = AppUpdates.install(context, found).isFailure
                    busy = false
                }
            }
            .padding(horizontal = 14.dp, vertical = 12.dp),
        verticalAlignment = Alignment.CenterVertically,
    ) {
        Box(Modifier.size(36.dp).clip(RoundedCornerShape(10.dp)).background(p.surface), contentAlignment = Alignment.Center) {
            Icon(Icons.Outlined.Download, null, tint = p.accent, modifier = Modifier.size(20.dp))
        }
        Column(Modifier.weight(1f).padding(horizontal = 12.dp), verticalArrangement = Arrangement.spacedBy(1.dp)) {
            Text(stringResource(R.string.update_title, found.version), color = p.text, style = Type.sub, fontWeight = FontWeight.SemiBold)
            Text(
                stringResource(
                    when {
                        busy -> R.string.update_downloading
                        failed || AppUpdates.installFailed -> R.string.update_failed
                        else -> R.string.update_text
                    },
                ),
                color = if (!busy && (failed || AppUpdates.installFailed)) p.danger else p.muted, style = Type.foot,
            )
        }
        Icon(Icons.AutoMirrored.Outlined.KeyboardArrowRight, null, tint = p.muted, modifier = Modifier.size(22.dp))
    }
}

/** 題名・ユーザー名・URL のどれかに検索語を含む項目。 */
private fun List<Item>.matching(query: String): List<Item> {
    val q = query.trim().lowercase()
    if (q.isEmpty()) return this
    return filter { it.title.lowercase().contains(q) || it.username.lowercase().contains(q) || it.url.lowercase().contains(q) }
}

@Composable
fun ListScreen(model: AppModel, approval: ApprovalModel, shared: SharedModel) {
    val p = LocalPalette.current
    var query by remember { mutableStateOf("") }

    // ほかのパスワードマネージャーからの移行。
    model.importFlow?.let { flow ->
        ImportScreen(model, shared, flow)
        return
    }
    // 端末間の同期。
    if (model.syncOpen) {
        DeviceSyncScreen(model)
        return
    }
    // 書きかけは AppModel が持つ（裏に回って施錠されても残り、解錠するとここへ戻る）。
    model.draft?.let { draft ->
        EditScreen(model, remember(model) { LocalEditStore(model) }, draft) { model.endDraft() }
        return
    }
    // パソコンと共有の項目の編集と詳細。
    shared.draft?.let { draft ->
        EditScreen(model, remember(shared) { SharedEditStore(shared) }, draft, sharedWithComputer = true) { shared.endDraft() }
        return
    }
    shared.opened?.let { item ->
        SharedDetailScreen(model, shared, item)
        return
    }

    val filtered = remember(query, model.items) { model.items.matching(query) }
    // 共有の区画は、共有の準備ができているときだけ出す。
    val sharedReady = shared.stage == SharedStage.Ready
    val sharedFiltered = remember(query, shared.items) { shared.items.matching(query) }

    Column(Modifier.fillMaxSize().topGlow(380.dp, 0.75f).safeDrawingPadding()) {
        // 印と「NoHack」、右にアイコンのボタン（承認・ロック・緑の追加）。
        Row(Modifier.fillMaxWidth().heightIn(min = 60.dp).padding(start = 20.dp, end = 10.dp), verticalAlignment = Alignment.CenterVertically) {
            BrandMark(30.dp)
            Text(
                "NoHack", Modifier.weight(1f).padding(start = 10.dp, end = 4.dp).semantics { heading() }, color = p.text,
                fontSize = 21.sp, lineHeight = 28.sp, fontWeight = FontWeight.Bold, maxLines = 1, overflow = TextOverflow.Ellipsis,
            )
            ApprovalButton(approval)
            BoxIconButton(Icons.Outlined.Lock, stringResource(R.string.lock_now)) {
                model.lockNow(manual = true)
                shared.lock()
            }
            BoxIconButton(Icons.Outlined.Add, stringResource(R.string.add_item), filled = true) { model.startDraft(null) }
            MoreMenu(model)
        }
        if (model.recoveryPending) RecoveryCard(model)
        val changed = model.sync.state != "removed" && model.sync.notices.isNotEmpty()
        if (changed || model.sync.state == "removed" || model.sync.peers.any { it.split }) {
            Box(Modifier.padding(horizontal = 20.dp).padding(top = 8.dp).clickable(role = Role.Button) { model.syncOpen = true }) { Notice(stringResource(if (changed) R.string.sync_changed else R.string.sync_stopped)) }
        }
        AutofillSetupCard()
        UpdateCard()

        if (model.items.isEmpty() && !sharedReady) {
            StatusChips(approval, Modifier.padding(horizontal = 20.dp).padding(top = 10.dp))
            Column(Modifier.fillMaxSize().padding(bottom = 72.dp), horizontalAlignment = Alignment.CenterHorizontally, verticalArrangement = Arrangement.Center) {
                GlowRing(96.dp) { Icon(Icons.Filled.Key, null, tint = p.accent, modifier = Modifier.size(40.dp)) }
                Text(stringResource(R.string.list_empty_title), Modifier.padding(top = 40.dp), color = p.text, fontSize = 20.sp, lineHeight = 28.sp, fontWeight = FontWeight.Bold)
                Text(stringResource(R.string.list_empty_text), Modifier.padding(top = 6.dp, start = 32.dp, end = 32.dp), color = p.muted, style = Type.sub, textAlign = TextAlign.Center)
                PrimaryButton(stringResource(R.string.add_first_item), Modifier.padding(top = 28.dp).widthIn(max = 260.dp), icon = Icons.Outlined.Add) { model.startDraft(null) }
                ImportLink(Modifier.padding(top = 8.dp, start = 24.dp, end = 24.dp)) { model.startImport() }
            }
        } else {
            SearchField(query, { query = it }, Modifier.padding(horizontal = 20.dp).padding(top = 6.dp))
            StatusChips(approval, Modifier.padding(horizontal = 20.dp).padding(top = 12.dp))
            val usernameLabel = stringResource(R.string.label_username)
            LazyColumn(Modifier.fillMaxSize(), contentPadding = PaddingValues(start = 8.dp, end = 8.dp, bottom = 88.dp)) {
                if (model.items.isNotEmpty()) {
                    item(key = "label") {
                        SectionLabel(
                            if (query.isBlank()) stringResource(R.string.all_items_count, model.items.size) else stringResource(R.string.search_results_count, filtered.size),
                            Modifier.padding(start = 12.dp, top = 20.dp, bottom = 8.dp),
                        )
                    }
                    itemsIndexed(filtered, key = { _, it -> it.id }) { _, item ->
                        ItemRow(
                            item, open = { model.startDraft(item) },
                            copyUsername = { model.copy(item.username, usernameLabel, 60) },
                            copyPassword = { model.copyPassword(item.id) }, copyCode = { model.copyCode(item.id) },
                        )
                    }
                }
                if (sharedReady) sharedSection(model, shared, sharedFiltered, query.isNotBlank())
                if (query.isNotBlank() && filtered.isEmpty() && (!sharedReady || sharedFiltered.isEmpty())) {
                    item {
                        Column(Modifier.fillMaxWidth().padding(horizontal = 32.dp, vertical = 48.dp), horizontalAlignment = Alignment.CenterHorizontally) {
                            Icon(Icons.Outlined.Search, null, tint = p.muted, modifier = Modifier.size(28.dp))
                            Text(stringResource(R.string.no_matches_title), Modifier.padding(top = 10.dp), color = p.text, style = Type.sub, fontWeight = FontWeight.SemiBold)
                            Text(stringResource(R.string.no_matches_text), Modifier.padding(top = 2.dp), color = p.muted, style = Type.foot)
                        }
                    }
                }
            }
        }
    }
}

/** 右上の「そのほか」のメニュー（移行など）。 */
@Composable
private fun MoreMenu(model: AppModel) {
    val p = LocalPalette.current
    var open by remember { mutableStateOf(false) }
    Box {
        BoxIconButton(Icons.Outlined.MoreVert, stringResource(R.string.more_menu)) { open = true }
        DropdownMenu(open, { open = false }, containerColor = p.fill, shape = RoundedCornerShape(14.dp)) {
            DropdownMenuItem(
                { Text(stringResource(R.string.import_entry)) },
                leadingIcon = { Icon(Icons.Outlined.FileOpen, null, tint = p.muted) },
                onClick = { open = false; model.startImport() },
            )
            DropdownMenuItem(
                { Text(stringResource(R.string.sync_title)) },
                leadingIcon = { Icon(Icons.Outlined.Laptop, null, tint = p.muted) },
                onClick = { open = false; model.error = null; model.syncOpen = true },
            )
        }
    }
}

/** 状態の小さな札を横に並べる。入りきらなければ折り返す。 */
@OptIn(ExperimentalLayoutApi::class)
@Composable
private fun StatusChips(approval: ApprovalModel, modifier: Modifier = Modifier) {
    FlowRow(modifier.fillMaxWidth(), horizontalArrangement = Arrangement.spacedBy(8.dp), verticalArrangement = Arrangement.spacedBy(8.dp)) {
        StatusChip(Icons.Outlined.Shield, stringResource(R.string.chip_keys_on_device))
        if (approval.state == PairState.Paired) StatusChip(Icons.Outlined.Laptop, stringResource(R.string.chip_paired))
    }
}

/** 帯の上の、アイコンだけのボタン。 */
@Composable
fun BarButton(icon: ImageVector, label: String, tint: Color = LocalPalette.current.text, onClick: () -> Unit) {
    Box(Modifier.size(48.dp).clip(CircleShape).clickable(role = Role.Button, onClick = onClick), contentAlignment = Alignment.Center) {
        Icon(icon, label, tint = tint, modifier = Modifier.size(23.dp))
    }
}

/**
 * 一覧の 1 行。この端末の項目と、パソコンと共有の項目で同じ見た目にする。
 * `working` の間は、パスワードのボタンの代わりに回る輪を出す（パソコンに頼んでいる間など）。
 */
@OptIn(ExperimentalFoundationApi::class)
@Composable
internal fun ItemRow(
    item: Item, open: () -> Unit, copyUsername: () -> Unit, copyPassword: () -> Unit, copyCode: () -> Unit, working: Boolean = false,
) {
    val p = LocalPalette.current
    var menu by remember { mutableStateOf(false) }
    val haptics = rememberHaptics()
    Row(
        Modifier.fillMaxWidth().clip(RoundedCornerShape(14.dp))
            .combinedClickable(onClick = open, onLongClick = { haptics.tick(); menu = true }, onLongClickLabel = stringResource(R.string.open_copy_menu))
            .heightIn(min = 64.dp).padding(start = 12.dp, end = 0.dp, top = 9.dp, bottom = 9.dp),
        verticalAlignment = Alignment.CenterVertically,
    ) {
        ItemMark(item.title, item.brand, item.icon)
        Column(Modifier.weight(1f).padding(start = 13.dp), verticalArrangement = Arrangement.spacedBy(1.dp)) {
            Row(verticalAlignment = Alignment.CenterVertically, horizontalArrangement = Arrangement.spacedBy(6.dp)) {
                Text(item.title, Modifier.weight(1f, fill = false), color = p.text, style = Type.body, fontWeight = FontWeight.SemiBold, maxLines = 1, overflow = TextOverflow.Ellipsis)
                if (item.hasPasskey) MiniTag(stringResource(R.string.tag_passkey))
                if (item.hasTotp) MiniTag(stringResource(R.string.tag_2fa))
            }
            Text(item.username.ifEmpty { stringResource(R.string.no_username) }, color = Color(0xFF74838A), style = Type.foot, maxLines = 1, overflow = TextOverflow.Ellipsis)
        }
        if (working) {
            val asking = stringResource(R.string.shared_asking)
            Box(Modifier.size(48.dp).semantics { contentDescription = asking }, contentAlignment = Alignment.Center) {
                CircularProgressIndicator(Modifier.size(20.dp), color = p.muted, strokeWidth = 2.dp)
            }
        } else {
            if (item.hasTotp) BarButton(Icons.Outlined.Pin, stringResource(R.string.copy_2fa_code), p.faint) { haptics.tick(); copyCode() }
            BarButton(Icons.Outlined.Key, stringResource(R.string.copy_password), p.faint) { haptics.tick(); copyPassword() }
        }
        DropdownMenu(menu, { menu = false }, containerColor = p.fill, shape = RoundedCornerShape(14.dp)) {
            DropdownMenuItem({ Text(stringResource(R.string.copy_username)) }, enabled = item.username.isNotEmpty(), onClick = { menu = false; copyUsername() })
            DropdownMenuItem({ Text(stringResource(R.string.copy_password)) }, enabled = !working, onClick = { menu = false; copyPassword() })
            if (item.hasTotp) DropdownMenuItem({ Text(stringResource(R.string.copy_2fa_code)) }, enabled = !working, onClick = { menu = false; copyCode() })
        }
    }
}

// 編集

/** 編集画面の読み書きの先。この端末の Vault か、パソコンと共有の Vault。 */
internal interface EditStore {
    val busy: Boolean

    /** 既存の項目の秘密を書きかけに読み込み、項目のパスキーを返す。 */
    suspend fun load(draft: Draft): List<PasskeyInfo>
    suspend fun save(id: String?, form: ItemForm): Boolean
    suspend fun delete(id: String): Boolean

    /** パスキーを消して、残りを返す。消せなければ null。 */
    suspend fun removePasskey(itemId: String, credentialId: ByteArray): List<PasskeyInfo>?
}

/** この端末の Vault（AppModel）。 */
private class LocalEditStore(private val model: AppModel) : EditStore {
    override val busy get() = model.busy
    override suspend fun load(draft: Draft) = model.loadDraft()
    override suspend fun save(id: String?, form: ItemForm) = model.save(id, form)
    override suspend fun delete(id: String) = model.delete(id)
    override suspend fun removePasskey(itemId: String, credentialId: ByteArray) =
        if (model.removePasskey(itemId, credentialId)) model.passkeys(itemId) else null
}

@Composable
internal fun EditScreen(model: AppModel, store: EditStore, draft: Draft, sharedWithComputer: Boolean = false, close: () -> Unit) {
    val p = LocalPalette.current
    val scope = rememberCoroutineScope()
    val item = draft.item
    var showPassword by remember { mutableStateOf(false) }
    var typingSecret by remember { mutableStateOf(false) }
    var scanning by remember { mutableStateOf(false) }
    var passkeys by remember { mutableStateOf(listOf<PasskeyInfo>()) }
    var removing by remember { mutableStateOf<PasskeyInfo?>(null) }
    var confirmDelete by remember { mutableStateOf(false) }

    // 読み取った（貼り付けた）秘密鍵を取り込み、空欄なら題名とユーザー名も補う。
    fun adopt(text: String) {
        draft.totp = text
        val (issuer, account) = otpAuthLabel(text)
        if (draft.title.isEmpty()) draft.title = issuer
        if (draft.username.isEmpty()) draft.username = account
    }

    // 既存の項目は、編集画面を開いたときにだけ秘密を読み込む。
    LaunchedEffect(draft) { passkeys = store.load(draft) }

    if (scanning) {
        QrScannerScreen(onScan = { adopt(it); scanning = false }, cancel = { scanning = false })
        return
    }
    BackHandler(onBack = close)

    Column(Modifier.fillMaxSize().topGlow(300.dp, 0.5f).safeDrawingPadding().imePadding()) {
        TopBar(
            if (item == null) stringResource(R.string.add_item) else stringResource(R.string.edit_item),
            leading = { LinkButton(stringResource(R.string.cancel), onClick = close) },
            trailing = {
                // 既存の項目は、秘密を読み込めるまで保存させない（空のパスワード・メモ・2FA で上書きしないため）。
                LinkButton(stringResource(R.string.save), color = p.accent, enabled = !store.busy && draft.title.isNotBlank() && draft.loaded) {
                    scope.launch { if (store.save(item?.id, ItemForm(draft.title, draft.username, draft.url, draft.password, draft.notes, draft.totp))) close() }
                }
            },
        )
        Column(
            Modifier.weight(1f).verticalScroll(rememberScrollState()).padding(horizontal = 16.dp).padding(top = 8.dp, bottom = 96.dp),
            verticalArrangement = Arrangement.spacedBy(22.dp),
        ) {
            if (sharedWithComputer) {
                // 共有の項目は、パソコンにも同じ変更が届く。秘密の読み込みにはパソコンの協力が要る。
                StatusChip(Icons.Outlined.Laptop, stringResource(R.string.shared_section))
                if (!draft.loaded && !draft.loadFailed) WaitingRow(stringResource(R.string.shared_asking))
            }
            if (draft.loadFailed) {
                Column(verticalArrangement = Arrangement.spacedBy(4.dp)) {
                    Notice(draft.loadError ?: stringResource(R.string.secret_load_failed))
                    LinkButton(stringResource(R.string.load_again), color = p.accent, enabled = !store.busy) { scope.launch { passkeys = store.load(draft) } }
                }
            }
            Group {
                Field(stringResource(R.string.field_title_hint), draft.title, { draft.title = it }, label = stringResource(R.string.field_title))
                Line()
                Field(stringResource(R.string.field_username_hint), draft.username, { draft.username = it }, plain = true, label = stringResource(R.string.label_username))
                Line()
                Field(stringResource(R.string.field_url_hint), draft.url, { draft.url = it }, plain = true, keyboard = KeyboardType.Uri, label = stringResource(R.string.field_url))
            }
            Group(stringResource(R.string.label_password)) {
                Field(stringResource(R.string.label_password), draft.password, { draft.password = it }, plain = true, keyboard = KeyboardType.Password, hidden = !showPassword, mono = true) {
                    BarButton(if (showPassword) Icons.Outlined.VisibilityOff else Icons.Outlined.Visibility, if (showPassword) stringResource(R.string.hide) else stringResource(R.string.show), p.muted) { showPassword = !showPassword }
                }
                Line()
                Action(stringResource(R.string.generate_password), Icons.Outlined.Key) { draft.password = model.generate(); showPassword = true }
            }
            TotpGroup(model, draft.totp, { draft.totp = it }, typingSecret, { typingSecret = it }, { scanning = true }, ::adopt)
            if (item != null && passkeys.isNotEmpty()) {
                Group(stringResource(R.string.group_passkeys), stringResource(R.string.passkeys_footer)) {
                    passkeys.forEachIndexed { i, info ->
                        if (i > 0) Line()
                        Row(Modifier.fillMaxWidth().padding(start = 14.dp, end = 2.dp).heightIn(min = 52.dp), verticalAlignment = Alignment.CenterVertically) {
                            Icon(Icons.Filled.Key, null, tint = p.accent, modifier = Modifier.size(20.dp))
                            Column(Modifier.weight(1f).padding(horizontal = 12.dp, vertical = 8.dp)) {
                                Text(info.rpId, color = p.text, style = Type.body, maxLines = 2, overflow = TextOverflow.Ellipsis)
                                if (info.userName.isNotEmpty()) Text(info.userName, color = p.muted, style = Type.foot, maxLines = 1, overflow = TextOverflow.Ellipsis)
                            }
                            BarButton(Icons.Outlined.Delete, stringResource(R.string.delete_this_passkey), p.danger) { removing = info }
                        }
                    }
                }
            }
            Group(stringResource(R.string.group_notes)) { Field(stringResource(R.string.group_notes), draft.notes, { draft.notes = it }, lines = 4) }
            if (item != null && !sharedWithComputer) PastValues(model, item.id)
            if (item != null) SecondaryButton(stringResource(R.string.delete_item), danger = true, icon = Icons.Outlined.Delete) { confirmDelete = true }
        }
    }

    if (confirmDelete && item != null) {
        Confirm(stringResource(R.string.confirm_delete_item), null, stringResource(R.string.delete), { confirmDelete = false }) {
            scope.launch { if (store.delete(item.id)) close() }
        }
    }
    removing?.let { info ->
        Confirm(stringResource(R.string.confirm_delete_passkey), stringResource(R.string.confirm_delete_passkey_text), stringResource(R.string.delete), { removing = null }) {
            scope.launch { if (item != null) store.removePasskey(item.id, info.credentialId)?.let { passkeys = it } }
        }
    }
}

/** 「以前の値」。2 台で別々に変えて、採用されなかったパスワードなどもここから取り出せる。 */
@Composable
private fun PastValues(model: AppModel, itemId: String) {
    val p = LocalPalette.current
    val scope = rememberCoroutineScope()
    var values by remember(itemId) { mutableStateOf<List<PastValue>?>(null) }
    var shown by remember(itemId) { mutableStateOf(setOf<Int>()) }
    Group(stringResource(R.string.past_values)) {
        val found = values
        if (found == null) {
            Action(stringResource(R.string.past_show), Icons.Outlined.Visibility) { scope.launch { values = model.itemHistory(itemId) } }
        } else if (found.isEmpty()) {
            Text(stringResource(R.string.past_none), Modifier.padding(14.dp), color = p.muted, style = Type.sub)
        }
        found?.forEachIndexed { i, past ->
            if (i > 0) Line()
            val label = stringResource(
                when (past.field) {
                    "password" -> R.string.label_password
                    "totp" -> R.string.group_2fa
                    "notes" -> R.string.group_notes
                    else -> R.string.label_username
                },
            )
            val at = android.text.format.DateUtils.formatDateTime(LocalContext.current, past.at.toLong() * 1000, android.text.format.DateUtils.FORMAT_SHOW_DATE or android.text.format.DateUtils.FORMAT_SHOW_TIME)
            Column(Modifier.fillMaxWidth().padding(start = 14.dp, end = 6.dp, top = 8.dp)) {
                Text("$label · $at", color = p.faint, style = Type.foot)
                Text(if (i in shown) past.value else "••••••••", color = p.text, style = Type.body, fontFamily = FontFamily.Monospace)
                Row {
                    LinkButton(stringResource(if (i in shown) R.string.hide else R.string.show), color = p.accent) { shown = if (i in shown) shown - i else shown + i }
                    LinkButton(stringResource(R.string.copy), color = p.accent) { model.copy(past.value, label) }
                }
            }
        }
    }
}

/** 確かめる小窓。`act` は取り返しのつかない操作。 */
@Composable
fun Confirm(title: String, text: String?, action: String, dismiss: () -> Unit, act: () -> Unit) {
    val p = LocalPalette.current
    AlertDialog(
        onDismissRequest = dismiss,
        title = { Text(title, style = Type.heading, color = p.text) },
        text = text?.let { { Text(it, style = Type.sub, color = p.muted) } },
        confirmButton = { TextButton({ dismiss(); act() }) { Text(action, color = p.danger, fontWeight = FontWeight.SemiBold) } },
        dismissButton = { TextButton(dismiss) { Text(stringResource(R.string.cancel), color = p.text) } },
        containerColor = p.fill, shape = RoundedCornerShape(22.dp),
    )
}

/** 入力欄をまとめる枠。 */
@Composable
internal fun Group(header: String? = null, footer: String? = null, content: @Composable () -> Unit) {
    val p = LocalPalette.current
    Column(verticalArrangement = Arrangement.spacedBy(7.dp)) {
        if (header != null) Text(header, Modifier.padding(start = 6.dp).semantics { heading() }, color = p.faint, style = Type.label)
        Column(Modifier.fillMaxWidth().clip(RoundedCornerShape(14.dp)).background(p.surface).border(1.dp, p.line, RoundedCornerShape(14.dp))) { content() }
        if (footer != null) Text(footer, Modifier.padding(horizontal = 6.dp), color = p.faint, style = Type.foot)
    }
}

@Composable
internal fun Line() = HorizontalDivider(Modifier.padding(start = 14.dp), color = LocalPalette.current.line)

@Composable
private fun Field(
    placeholder: String, value: String, change: (String) -> Unit, plain: Boolean = false, keyboard: KeyboardType = KeyboardType.Text,
    hidden: Boolean = false, mono: Boolean = false, lines: Int = 1, label: String? = null, trailing: @Composable (() -> Unit)? = null,
) {
    val p = LocalPalette.current
    Row(Modifier.fillMaxWidth().heightIn(min = 52.dp).padding(start = 14.dp, end = if (trailing != null) 2.dp else 14.dp), verticalAlignment = Alignment.CenterVertically) {
        Column(Modifier.weight(1f).padding(vertical = if (label != null) 9.dp else 12.dp), verticalArrangement = Arrangement.spacedBy(1.dp)) {
            // 入力したあとも、何の欄かが分かるように、名前を小さく残す。
            if (label != null) Text(label, color = p.faint, fontSize = 12.5.sp, lineHeight = 17.sp, fontWeight = FontWeight.Medium)
            Box {
            if (value.isEmpty()) Text(placeholder, color = p.faint, style = Type.body)
            BasicTextField(
                value, change, Modifier.fillMaxWidth().semantics { contentDescription = label ?: placeholder },
                textStyle = Type.body.copy(color = p.text, fontFamily = if (mono) FontFamily.Monospace else FontFamily.Default),
                singleLine = lines == 1, minLines = lines, cursorBrush = SolidColor(p.accent),
                visualTransformation = if (hidden) PasswordVisualTransformation() else VisualTransformation.None,
                keyboardOptions = KeyboardOptions(
                    capitalization = if (plain) KeyboardCapitalization.None else KeyboardCapitalization.Sentences,
                    autoCorrectEnabled = !plain, keyboardType = keyboard,
                ),
            )
            }
        }
        trailing?.invoke()
    }
}

/** 枠の中の、押せる行。 */
@Composable
internal fun Action(text: String, icon: ImageVector, color: Color = LocalPalette.current.text, strong: Boolean = false, onClick: () -> Unit) {
    Row(Modifier.fillMaxWidth().clickable(role = Role.Button, onClick = onClick).heightIn(min = 52.dp).padding(horizontal = 14.dp), verticalAlignment = Alignment.CenterVertically) {
        Icon(icon, null, tint = if (color == LocalPalette.current.text) LocalPalette.current.accent else color, modifier = Modifier.size(20.dp))
        Text(text, Modifier.padding(start = 12.dp, top = 12.dp, bottom = 12.dp), color = color, style = Type.body, fontWeight = if (strong) FontWeight.SemiBold else FontWeight.Normal)
    }
}

// 確認コード（2FA）

/** 編集画面の 2FA の区画。未設定なら「QR を読む」を主役に、設定済みなら動くコードを見せる。 */
@Composable
private fun TotpGroup(
    model: AppModel, totp: String, setTotp: (String) -> Unit, typing: Boolean, setTyping: (Boolean) -> Unit, scan: () -> Unit, adopt: (String) -> Unit,
) {
    val p = LocalPalette.current
    val context = LocalContext.current
    var problem by remember { mutableStateOf<String?>(null) }
    val clipboardEmpty = stringResource(R.string.clipboard_empty)
    val notSecret = stringResource(R.string.not_2fa_secret)
    val footer = stringResource(if (totp.isEmpty()) R.string.totp_footer_empty else R.string.totp_footer_set)
    Group(stringResource(R.string.group_2fa), footer) {
        if (totp.isEmpty() || typing) {
            Action(stringResource(R.string.scan_qr), Icons.Outlined.QrCodeScanner, strong = true, onClick = scan)
            Line()
            Action(stringResource(R.string.paste_secret), Icons.Outlined.ContentPaste) {
                val text = context.getSystemService(ClipboardManager::class.java)?.primaryClip?.takeIf { it.itemCount > 0 }
                    ?.getItemAt(0)?.coerceToText(context)?.toString()?.trim().orEmpty()
                when {
                    text.isEmpty() -> problem = clipboardEmpty
                    runCatching { totpPreview(text) }.isSuccess -> { problem = null; setTyping(false); adopt(text) }
                    else -> problem = notSecret
                }
            }
            Line()
            Action(stringResource(R.string.enter_secret), Icons.Outlined.Keyboard) { setTyping(!typing) }
            if (typing) {
                Line()
                Field(stringResource(R.string.secret_example), totp, setTotp, plain = true, mono = true)
            }
        } else {
            TotpCard(model, totp)
            Line()
            Action(stringResource(R.string.rescan_qr), Icons.Outlined.QrCodeScanner, onClick = scan)
            Line()
            Action(stringResource(R.string.remove_2fa), Icons.Outlined.Delete, color = p.danger) { setTotp(""); setTyping(false) }
        }
        problem?.let { Text(it, Modifier.padding(horizontal = 14.dp, vertical = 10.dp), color = p.danger, style = Type.foot) }
    }
}

/** 動く確認コード。残り時間を輪で見せ、最後の 5 秒は赤にする。 */
@Composable
private fun TotpCard(model: AppModel, secret: String) {
    val p = LocalPalette.current
    val haptics = rememberHaptics()
    val code by produceState<TotpCode?>(null, secret) {
        while (true) {
            value = runCatching { totpPreview(secret) }.getOrNull()
            delay(1000)
        }
    }
    val c = code
    if (c == null) {
        Row(Modifier.padding(14.dp), horizontalArrangement = Arrangement.spacedBy(10.dp), verticalAlignment = Alignment.CenterVertically) {
            Icon(Icons.Filled.Warning, null, tint = p.danger, modifier = Modifier.size(18.dp))
            Text(stringResource(R.string.totp_invalid), color = p.danger, style = Type.sub)
        }
        return
    }
    val left = c.secondsLeft.toInt()
    val color = if (left <= 5) p.danger else p.text
    val half = c.code.length / 2
    val codeLabel = stringResource(R.string.label_2fa_code)
    val description = pluralStringResource(R.plurals.totp_a11y, left, c.code, left)
    Row(
        Modifier.fillMaxWidth().clickable(role = Role.Button) { haptics.tick(); model.copy(c.code, codeLabel, 30) }.padding(horizontal = 14.dp, vertical = 14.dp)
            .semantics(mergeDescendants = true) { contentDescription = description },
        verticalAlignment = Alignment.CenterVertically,
    ) {
        Text(
            c.code.take(half) + " " + c.code.drop(half), Modifier.weight(1f), color = color,
            fontSize = with(LocalDensity.current) { 30.dp.toSp() }, fontWeight = FontWeight.SemiBold, fontFamily = FontFamily.Monospace, maxLines = 1, softWrap = false,
        )
        Box(Modifier.size(36.dp), contentAlignment = Alignment.Center) {
            val ring = if (left <= 5) p.danger else p.accent
            val track = p.surface3
            Canvas(Modifier.fillMaxSize()) {
                val w = 4.dp.toPx()
                val box = Size(size.width - w, size.height - w)
                drawArc(track, 0f, 360f, false, Offset(w / 2, w / 2), box, style = Stroke(w))
                drawArc(ring, -90f, 360f * left / c.period.toInt().coerceAtLeast(1), false, Offset(w / 2, w / 2), box, style = Stroke(w, cap = StrokeCap.Round))
            }
            Text("$left", color = p.muted, fontSize = with(LocalDensity.current) { 11.dp.toSp() })
        }
    }
}

/** otpauth://totp/発行元:アカウント?issuer=… から、題名とユーザー名の候補を取り出す。 */
fun otpAuthLabel(text: String): Pair<String, String> {
    val uri = runCatching { Uri.parse(text.trim()) }.getOrNull() ?: return "" to ""
    if (uri.scheme?.lowercase() != "otpauth") return "" to ""
    val label = (uri.path ?: "").trim('/')
    val queryIssuer = runCatching { uri.getQueryParameter("issuer") }.getOrNull().orEmpty()
    val colon = label.indexOf(':')
    return if (colon >= 0) {
        queryIssuer.ifEmpty { label.substring(0, colon) } to label.substring(colon + 1).trim()
    } else {
        queryIssuer to label
    }
}
