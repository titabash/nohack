package com.moontechnica.nohack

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
import androidx.compose.foundation.layout.Box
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
import androidx.compose.foundation.lazy.items
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.shape.CircleShape
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.foundation.text.BasicTextField
import androidx.compose.foundation.text.KeyboardOptions
import androidx.compose.foundation.verticalScroll
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.filled.Key
import androidx.compose.material.icons.filled.Warning
import androidx.compose.material.icons.outlined.Add
import androidx.compose.material.icons.outlined.ContentPaste
import androidx.compose.material.icons.outlined.Delete
import androidx.compose.material.icons.outlined.Key
import androidx.compose.material.icons.outlined.Keyboard
import androidx.compose.material.icons.outlined.Lock
import androidx.compose.material.icons.outlined.Pin
import androidx.compose.material.icons.outlined.QrCodeScanner
import androidx.compose.material.icons.outlined.Search
import androidx.compose.material.icons.outlined.Visibility
import androidx.compose.material.icons.outlined.VisibilityOff
import androidx.compose.material3.AlertDialog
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
import androidx.compose.ui.semantics.Role
import androidx.compose.ui.semantics.contentDescription
import androidx.compose.ui.semantics.semantics
import androidx.compose.ui.text.font.FontFamily
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.text.input.KeyboardCapitalization
import androidx.compose.ui.text.input.KeyboardType
import androidx.compose.ui.text.input.PasswordVisualTransformation
import androidx.compose.ui.text.input.VisualTransformation
import androidx.compose.ui.text.style.TextOverflow
import androidx.compose.ui.unit.dp
import androidx.compose.ui.unit.sp
import kotlinx.coroutines.delay
import kotlinx.coroutines.launch
import uniffi.mobile_core.Item
import uniffi.mobile_core.ItemForm
import uniffi.mobile_core.PasskeyInfo
import uniffi.mobile_core.TotpCode
import uniffi.mobile_core.totpPreview

/** 自動入力の提供元が NoHack になっていないとき、設定へ案内する。 */
@Composable
private fun AutofillSetupCard() {
    val p = LocalPalette.current
    val context = LocalContext.current
    val manager = remember { context.getSystemService(android.view.autofill.AutofillManager::class.java) }
    var enabled by remember { mutableStateOf(true) }
    // 設定から戻ってきたときに、確かめ直す。
    androidx.lifecycle.compose.LifecycleResumeEffect(Unit) {
        enabled = manager == null || !manager.isAutofillSupported || manager.hasEnabledAutofillServices()
        onPauseOrDispose { }
    }
    if (enabled) return
    val shape = RoundedCornerShape(14.dp)
    Row(
        Modifier.padding(horizontal = 16.dp).padding(top = 12.dp).fillMaxWidth().clip(shape).background(p.surface).border(1.dp, p.line, shape)
            .clickable(role = Role.Button) {
                val open = android.content.Intent(android.provider.Settings.ACTION_REQUEST_SET_AUTOFILL_SERVICE, android.net.Uri.parse("package:" + context.packageName))
                try { context.startActivity(open) } catch (e: Exception) { }
            }
            .padding(horizontal = 14.dp, vertical = 12.dp),
        verticalAlignment = Alignment.CenterVertically,
    ) {
        Icon(Icons.Outlined.Key, null, tint = p.accent, modifier = Modifier.size(22.dp))
        Column(Modifier.weight(1f).padding(start = 12.dp)) {
            Text("自動入力を有効にする", color = p.text, style = Type.body, fontWeight = FontWeight.SemiBold)
            Text("他のアプリやブラウザのログイン欄に、NoHack から入力できます。", color = p.muted, style = Type.foot)
        }
    }
}

/** 編集する相手。`item` が null なら、新しい項目。 */
private data class EditTarget(val item: Item?)

@Composable
fun ListScreen(model: AppModel, approval: ApprovalModel) {
    val p = LocalPalette.current
    var query by remember { mutableStateOf("") }
    var editing by remember { mutableStateOf<EditTarget?>(null) }

    editing?.let { target ->
        EditScreen(model, target.item) { editing = null }
        return
    }

    val filtered = remember(query, model.items) {
        val q = query.trim().lowercase()
        if (q.isEmpty()) model.items
        else model.items.filter { it.title.lowercase().contains(q) || it.username.lowercase().contains(q) || it.url.lowercase().contains(q) }
    }

    Column(Modifier.fillMaxSize().safeDrawingPadding()) {
        Row(Modifier.fillMaxWidth().height(52.dp).padding(horizontal = 8.dp), verticalAlignment = Alignment.CenterVertically) {
            BarButton(Icons.Outlined.Lock, "今すぐロック") { model.lockNow(manual = true) }
            Spacer(Modifier.weight(1f))
            ApprovalButton(approval)
            BarButton(Icons.Outlined.Add, "項目を追加") { editing = EditTarget(null) }
        }
        Text("NoHack", Modifier.padding(horizontal = 20.dp), color = p.text, fontSize = 32.sp, fontWeight = FontWeight.Bold)
        AutofillSetupCard()

        if (model.items.isEmpty()) {
            Column(Modifier.fillMaxSize().padding(bottom = 72.dp), horizontalAlignment = Alignment.CenterHorizontally, verticalArrangement = Arrangement.Center) {
                IconBadge(Icons.Filled.Key)
                Text("まだ項目がありません", Modifier.padding(top = 20.dp), color = p.text, style = Type.heading)
                Text("ログイン情報を追加すると、ここに並びます。", Modifier.padding(top = 6.dp), color = p.muted, style = Type.sub)
                PrimaryButton("最初の項目を追加", Modifier.padding(top = 24.dp).widthIn(max = 240.dp), icon = Icons.Outlined.Add) { editing = EditTarget(null) }
            }
        } else {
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
                items(filtered, key = { it.id }) { item ->
                    ItemRow(model, item) { editing = EditTarget(item) }
                    HorizontalDivider(Modifier.padding(start = 68.dp), color = p.line)
                }
                if (filtered.isEmpty()) {
                    item { Text("一致する項目がありません", Modifier.fillMaxWidth().padding(40.dp), color = p.muted, style = Type.sub, textAlign = androidx.compose.ui.text.style.TextAlign.Center) }
                }
            }
        }
    }
}

/** 帯の上の、アイコンだけのボタン。 */
@Composable
fun BarButton(icon: ImageVector, label: String, tint: Color = LocalPalette.current.text, onClick: () -> Unit) {
    Box(Modifier.size(44.dp).clip(CircleShape).clickable(role = Role.Button, onClick = onClick), contentAlignment = Alignment.Center) {
        Icon(icon, label, tint = tint, modifier = Modifier.size(23.dp))
    }
}

@OptIn(ExperimentalFoundationApi::class)
@Composable
private fun ItemRow(model: AppModel, item: Item, open: () -> Unit) {
    val p = LocalPalette.current
    var menu by remember { mutableStateOf(false) }
    Row(
        Modifier.fillMaxWidth().combinedClickable(onClick = open, onLongClick = { menu = true }).padding(start = 16.dp, end = 6.dp, top = 10.dp, bottom = 10.dp),
        verticalAlignment = Alignment.CenterVertically,
    ) {
        LetterAvatar(item.title)
        Column(Modifier.weight(1f).padding(start = 12.dp), verticalArrangement = Arrangement.spacedBy(1.dp)) {
            Text(item.title, color = p.text, style = Type.body, fontWeight = FontWeight.SemiBold, maxLines = 1, overflow = TextOverflow.Ellipsis)
            Row(verticalAlignment = Alignment.CenterVertically, horizontalArrangement = Arrangement.spacedBy(4.dp)) {
                if (item.hasPasskey) Icon(Icons.Filled.Key, "パスキーあり", tint = p.accent, modifier = Modifier.size(14.dp))
                Text(item.username.ifEmpty { "ユーザー名なし" }, color = p.muted, style = Type.foot, maxLines = 1, overflow = TextOverflow.Ellipsis)
            }
        }
        if (item.hasTotp) BarButton(Icons.Outlined.Pin, "確認コードをコピー", p.muted) { model.copyCode(item.id) }
        BarButton(Icons.Outlined.Key, "パスワードをコピー", p.muted) { model.copyPassword(item.id) }
        DropdownMenu(menu, { menu = false }) {
            DropdownMenuItem({ Text("ユーザー名をコピー") }, enabled = item.username.isNotEmpty(), onClick = { menu = false; model.copy(item.username, "ユーザー名", 60) })
            DropdownMenuItem({ Text("パスワードをコピー") }, onClick = { menu = false; model.copyPassword(item.id) })
            if (item.hasTotp) DropdownMenuItem({ Text("確認コードをコピー") }, onClick = { menu = false; model.copyCode(item.id) })
        }
    }
}

// 編集

@Composable
private fun EditScreen(model: AppModel, item: Item?, close: () -> Unit) {
    val p = LocalPalette.current
    val scope = rememberCoroutineScope()
    var title by remember { mutableStateOf(item?.title ?: "") }
    var username by remember { mutableStateOf(item?.username ?: "") }
    var url by remember { mutableStateOf(item?.url ?: "") }
    var password by remember { mutableStateOf("") }
    var notes by remember { mutableStateOf("") }
    var totp by remember { mutableStateOf("") }
    var showPassword by remember { mutableStateOf(false) }
    var typingSecret by remember { mutableStateOf(false) }
    var scanning by remember { mutableStateOf(false) }
    var passkeys by remember { mutableStateOf(listOf<PasskeyInfo>()) }
    var removing by remember { mutableStateOf<PasskeyInfo?>(null) }
    var confirmDelete by remember { mutableStateOf(false) }

    // 読み取った（貼り付けた）秘密鍵を取り込み、空欄なら題名とユーザー名も補う。
    fun adopt(text: String) {
        totp = text
        val (issuer, account) = otpAuthLabel(text)
        if (title.isEmpty()) title = issuer
        if (username.isEmpty()) username = account
    }

    // 既存の項目は、編集画面を開いたときにだけ秘密を読み込む。
    LaunchedEffect(item?.id) {
        if (item == null) return@LaunchedEffect
        if (item.hasPasskey) passkeys = model.passkeys(item.id)
        model.secret(item.id)?.let {
            password = it.password
            notes = it.notes
            totp = it.totp
        }
    }

    if (scanning) {
        QrScannerScreen(onScan = { adopt(it); scanning = false }, cancel = { scanning = false })
        return
    }
    BackHandler(onBack = close)

    Column(Modifier.fillMaxSize().safeDrawingPadding().imePadding()) {
        TopBar(
            if (item == null) "項目を追加" else "項目を編集",
            leading = { LinkButton("キャンセル", onClick = close) },
            trailing = {
                LinkButton("保存", color = p.accent, enabled = !model.busy && title.isNotBlank()) {
                    scope.launch { if (model.save(item?.id, ItemForm(title, username, url, password, notes, totp))) close() }
                }
            },
        )
        Column(
            Modifier.weight(1f).verticalScroll(rememberScrollState()).padding(horizontal = 16.dp).padding(top = 4.dp, bottom = 96.dp),
            verticalArrangement = Arrangement.spacedBy(20.dp),
        ) {
            Group {
                Field("題名", title, { title = it })
                Line()
                Field("ユーザー名", username, { username = it }, plain = true)
                Line()
                Field("URL", url, { url = it }, plain = true, keyboard = KeyboardType.Uri)
            }
            Group("パスワード") {
                Field("パスワード", password, { password = it }, plain = true, keyboard = KeyboardType.Password, hidden = !showPassword, mono = true) {
                    BarButton(if (showPassword) Icons.Outlined.VisibilityOff else Icons.Outlined.Visibility, if (showPassword) "隠す" else "表示", p.muted) { showPassword = !showPassword }
                }
                Line()
                Action("パスワードを生成", Icons.Outlined.Key) { password = model.generate(); showPassword = true }
            }
            TotpGroup(model, totp, { totp = it }, typingSecret, { typingSecret = it }, { scanning = true }, ::adopt)
            if (item != null && passkeys.isNotEmpty()) {
                Group("パスキー", "サイトでパスキーを削除しても、ここには残ります。不要になったものはここで削除してください。") {
                    passkeys.forEachIndexed { i, info ->
                        if (i > 0) Line()
                        Row(Modifier.fillMaxWidth().padding(start = 14.dp, end = 4.dp).heightIn(min = 50.dp), verticalAlignment = Alignment.CenterVertically) {
                            Icon(Icons.Filled.Key, null, tint = p.accent, modifier = Modifier.size(20.dp))
                            Text(if (info.userName.isEmpty()) info.rpId else "${info.rpId}（${info.userName}）", Modifier.weight(1f).padding(horizontal = 12.dp), color = p.text, style = Type.body)
                            BarButton(Icons.Outlined.Delete, "このパスキーを削除", p.danger) { removing = info }
                        }
                    }
                }
            }
            Group("メモ") { Field("メモ", notes, { notes = it }, lines = 4) }
            if (item != null) SecondaryButton("この項目を削除", danger = true, icon = Icons.Outlined.Delete) { confirmDelete = true }
        }
    }

    if (confirmDelete && item != null) {
        Confirm("この項目を削除しますか？", null, "削除", { confirmDelete = false }) {
            scope.launch { if (model.delete(item.id)) close() }
        }
    }
    removing?.let { info ->
        Confirm("このパスキーを削除しますか？", "削除すると、このパスキーでのログインはできなくなります。", "削除", { removing = null }) {
            scope.launch { if (item != null && model.removePasskey(item.id, info.credentialId)) passkeys = model.passkeys(item.id) }
        }
    }
}

/** 確かめる小窓。`act` は取り返しのつかない操作。 */
@Composable
fun Confirm(title: String, text: String?, action: String, dismiss: () -> Unit, act: () -> Unit) {
    val p = LocalPalette.current
    AlertDialog(
        onDismissRequest = dismiss,
        title = { Text(title, style = Type.heading) },
        text = text?.let { { Text(it, style = Type.sub, color = p.muted) } },
        confirmButton = { TextButton({ dismiss(); act() }) { Text(action, color = p.danger, fontWeight = FontWeight.SemiBold) } },
        dismissButton = { TextButton(dismiss) { Text("キャンセル", color = p.text) } },
        containerColor = p.surface,
    )
}

/** 入力欄をまとめる枠。 */
@Composable
private fun Group(header: String? = null, footer: String? = null, content: @Composable () -> Unit) {
    val p = LocalPalette.current
    Column(verticalArrangement = Arrangement.spacedBy(7.dp)) {
        if (header != null) Text(header, Modifier.padding(start = 6.dp), color = p.muted, style = Type.foot, fontWeight = FontWeight.SemiBold)
        Column(Modifier.fillMaxWidth().clip(RoundedCornerShape(14.dp)).background(p.surface).border(1.dp, p.line, RoundedCornerShape(14.dp))) { content() }
        if (footer != null) Text(footer, Modifier.padding(horizontal = 6.dp), color = p.muted, style = Type.foot)
    }
}

@Composable
private fun Line() = HorizontalDivider(Modifier.padding(start = 14.dp), color = LocalPalette.current.line)

@Composable
private fun Field(
    placeholder: String, value: String, change: (String) -> Unit, plain: Boolean = false, keyboard: KeyboardType = KeyboardType.Text,
    hidden: Boolean = false, mono: Boolean = false, lines: Int = 1, trailing: @Composable (() -> Unit)? = null,
) {
    val p = LocalPalette.current
    Row(Modifier.fillMaxWidth().heightIn(min = 50.dp).padding(start = 14.dp, end = if (trailing != null) 4.dp else 14.dp), verticalAlignment = Alignment.CenterVertically) {
        Box(Modifier.weight(1f).padding(vertical = 12.dp)) {
            if (value.isEmpty()) Text(placeholder, color = p.muted.copy(alpha = 0.75f), style = Type.body)
            BasicTextField(
                value, change, Modifier.fillMaxWidth(),
                textStyle = Type.body.copy(color = p.text, fontFamily = if (mono) FontFamily.Monospace else FontFamily.Default),
                singleLine = lines == 1, minLines = lines, cursorBrush = SolidColor(p.accent),
                visualTransformation = if (hidden) PasswordVisualTransformation() else VisualTransformation.None,
                keyboardOptions = KeyboardOptions(
                    capitalization = if (plain) KeyboardCapitalization.None else KeyboardCapitalization.Sentences,
                    autoCorrectEnabled = !plain, keyboardType = keyboard,
                ),
            )
        }
        trailing?.invoke()
    }
}

/** 枠の中の、押せる行。 */
@Composable
private fun Action(text: String, icon: ImageVector, color: Color = LocalPalette.current.text, strong: Boolean = false, onClick: () -> Unit) {
    Row(Modifier.fillMaxWidth().clickable(role = Role.Button, onClick = onClick).heightIn(min = 50.dp).padding(horizontal = 14.dp), verticalAlignment = Alignment.CenterVertically) {
        Icon(icon, null, tint = color, modifier = Modifier.size(20.dp))
        Text(text, Modifier.padding(start = 12.dp), color = color, style = Type.body, fontWeight = if (strong) FontWeight.SemiBold else FontWeight.Normal)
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
    val footer = if (totp.isEmpty()) {
        "サイトの 2 段階認証の設定に出る QR コードを読み取ります。QR を読めないときは、「セットアップキー」をコピーして貼り付けてください。"
    } else {
        "コードをタップするとコピーします（30 秒後にクリップボードから消します）。"
    }
    Group("確認コード（2FA）", footer) {
        if (totp.isEmpty() || typing) {
            Action("QR コードを読み取る", Icons.Outlined.QrCodeScanner, strong = true, onClick = scan)
            Line()
            Action("コピーした秘密鍵を貼り付ける", Icons.Outlined.ContentPaste) {
                val text = context.getSystemService(ClipboardManager::class.java)?.primaryClip?.takeIf { it.itemCount > 0 }
                    ?.getItemAt(0)?.coerceToText(context)?.toString()?.trim().orEmpty()
                when {
                    text.isEmpty() -> problem = "クリップボードに何もありません。"
                    runCatching { totpPreview(text) }.isSuccess -> { problem = null; setTyping(false); adopt(text) }
                    else -> problem = "これは 2FA の秘密鍵ではないようです。サイトの「セットアップキー」をコピーしてください。"
                }
            }
            Line()
            Action("秘密鍵を入力する", Icons.Outlined.Keyboard) { setTyping(!typing) }
            if (typing) {
                Line()
                Field("例: JBSWY3DPEHPK3PXP", totp, setTotp, plain = true, mono = true)
            }
        } else {
            TotpCard(model, totp)
            Line()
            Action("QR を読み取り直す", Icons.Outlined.QrCodeScanner, onClick = scan)
            Line()
            Action("2FA を外す", Icons.Outlined.Delete, color = p.danger) { setTotp(""); setTyping(false) }
        }
        problem?.let { Text(it, Modifier.padding(horizontal = 14.dp, vertical = 10.dp), color = p.danger, style = Type.foot) }
    }
}

/** 動く確認コード。残り時間を輪で見せ、最後の 5 秒は赤にする。 */
@Composable
private fun TotpCard(model: AppModel, secret: String) {
    val p = LocalPalette.current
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
            Text("この秘密鍵ではコードを作れません", color = p.danger, style = Type.sub)
        }
        return
    }
    val left = c.secondsLeft.toInt()
    val color = if (left <= 5) p.danger else p.text
    val half = c.code.length / 2
    Row(
        Modifier.fillMaxWidth().clickable { model.copy(c.code, "確認コード", 30) }.padding(horizontal = 14.dp, vertical = 14.dp)
            .semantics(mergeDescendants = true) { contentDescription = "確認コード ${c.code}、残り $left 秒。タップでコピー" },
        verticalAlignment = Alignment.CenterVertically,
    ) {
        Text(c.code.take(half) + " " + c.code.drop(half), Modifier.weight(1f), color = color, fontSize = 32.sp, fontWeight = FontWeight.SemiBold, fontFamily = FontFamily.Monospace)
        Box(Modifier.size(36.dp), contentAlignment = Alignment.Center) {
            val ring = if (left <= 5) p.danger else p.accent
            val track = p.fill
            Canvas(Modifier.fillMaxSize()) {
                val w = 4.dp.toPx()
                val box = Size(size.width - w, size.height - w)
                drawArc(track, 0f, 360f, false, Offset(w / 2, w / 2), box, style = Stroke(w))
                drawArc(ring, -90f, 360f * left / c.period.toInt().coerceAtLeast(1), false, Offset(w / 2, w / 2), box, style = Stroke(w, cap = StrokeCap.Round))
            }
            Text("$left", color = p.muted, fontSize = 11.sp)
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
