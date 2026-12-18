package com.moontechnica.nohack

import androidx.activity.compose.BackHandler
import androidx.compose.animation.AnimatedVisibility
import androidx.compose.animation.core.tween
import androidx.compose.animation.fadeIn
import androidx.compose.animation.fadeOut
import androidx.compose.animation.slideInVertically
import androidx.compose.animation.slideOutVertically
import androidx.compose.foundation.background
import androidx.compose.foundation.border
import androidx.compose.foundation.selection.toggleable
import androidx.compose.foundation.text.BasicTextField
import androidx.compose.foundation.text.KeyboardOptions
import androidx.compose.foundation.layout.heightIn
import androidx.compose.material.icons.automirrored.outlined.ArrowBack
import androidx.compose.ui.graphics.SolidColor
import androidx.compose.ui.semantics.Role
import androidx.compose.ui.semantics.contentDescription
import androidx.compose.ui.semantics.heading
import androidx.compose.ui.semantics.semantics
import androidx.compose.ui.text.input.KeyboardCapitalization
import androidx.compose.ui.text.input.KeyboardType
import androidx.compose.ui.text.style.TextOverflow
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Box
import androidx.compose.foundation.layout.BoxWithConstraints
import androidx.compose.foundation.layout.ColumnScope
import androidx.compose.foundation.layout.IntrinsicSize
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.Spacer
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.height
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.safeDrawingPadding
import androidx.compose.foundation.layout.size
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.foundation.text.selection.SelectionContainer
import androidx.compose.foundation.verticalScroll
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.filled.Warning
import androidx.compose.material.icons.outlined.Fingerprint
import androidx.compose.material.icons.outlined.Lock
import androidx.compose.material.icons.outlined.Memory
import androidx.compose.material.icons.outlined.SwapHoriz
import androidx.compose.material3.CircularProgressIndicator
import androidx.compose.material3.Icon
import androidx.compose.material3.Switch
import androidx.compose.material3.SwitchDefaults
import androidx.compose.material3.Text
import androidx.compose.runtime.Composable
import androidx.compose.runtime.LaunchedEffect
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.saveable.rememberSaveable
import androidx.compose.runtime.setValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.draw.clip
import androidx.compose.ui.graphics.vector.ImageVector
import androidx.compose.ui.res.stringResource
import androidx.compose.ui.text.font.FontFamily
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.text.style.TextAlign
import androidx.compose.ui.unit.dp
import uniffi.mobile_core.RecoveryInfo

@Composable
fun Root(model: AppModel, approval: ApprovalModel, shared: SharedModel) {
    val p = LocalPalette.current
    Box(Modifier.fillMaxSize().background(p.bg)) {
        when (val screen = model.screen) {
            Screen.Loading -> Box(Modifier.fillMaxSize(), contentAlignment = Alignment.Center) { CircularProgressIndicator(color = p.muted) }
            Screen.Setup -> Box(Modifier.fillMaxSize()) {
                SetupScreen(model)
                // Vault をまだ作っていなくても、承認する端末としては使える。
                Box(Modifier.align(Alignment.TopEnd).safeDrawingPadding().padding(8.dp)) { ApprovalButton(approval) }
            }
            is Screen.Shares -> SharesScreen(model, screen.info)
            Screen.Locked -> LockedScreen(model, approval)
            Screen.Recover -> RecoverScreen(model)
            Screen.List -> ListScreen(model, approval, shared)
        }
        // パソコンの承認。Vault を解錠していなくても使える。下からそっと出す。
        AnimatedVisibility(
            approval.sheet,
            enter = slideInVertically(tween(240)) { it / 8 } + fadeIn(tween(180)),
            exit = slideOutVertically(tween(180)) { it / 8 } + fadeOut(tween(140)),
        ) { ApprovalScreen(approval, shared) }

        Column(
            Modifier.align(Alignment.BottomCenter).safeDrawingPadding().padding(horizontal = 16.dp, vertical = 8.dp),
            verticalArrangement = Arrangement.spacedBy(8.dp),
        ) {
            ToastSlot(model.error) { Toast(it, isError = true) { model.error = null } }
            // 共有の項目の失敗。詳細の画面では、その操作の下に出すので、ここには出さない。
            val sharedInline = shared.draft == null && shared.opened != null
            ToastSlot(shared.failure?.text?.takeIf { model.screen == Screen.List && !sharedInline }) { Toast(it, isError = true) { shared.failure = null } }
            // コピーの知らせは、OS が左下に出すクリップボードの小窓に隠れないように、少し上に出す。
            ToastSlot(model.notice) { Box(Modifier.padding(bottom = 84.dp)) { Toast(it, isError = false) } }
        }
    }
    // 承認の依頼が届いたら、自動で承認の画面を開く。
    LaunchedEffect(approval.pending.size) {
        if (approval.pending.isNotEmpty()) approval.sheet = true
    }
    // 鍵を分けて持つ側の依頼と、構成の提案も同じ画面で扱う。
    LaunchedEffect(shared.requests.size, shared.stage is SharedStage.Proposal) {
        approval.extraWaiting = shared.requests.size
        if (shared.requests.isNotEmpty() || shared.stage is SharedStage.Proposal) approval.sheet = true
    }
}

/** 知らせを、ふわりと出し入れする。消えていく間も、最後の文面を出しておく。 */
@Composable
private fun ToastSlot(text: String?, content: @Composable (String) -> Unit) {
    var last by remember { mutableStateOf(text ?: "") }
    if (text != null) last = text
    AnimatedVisibility(
        text != null,
        enter = slideInVertically(tween(200)) { it / 2 } + fadeIn(tween(160)),
        exit = fadeOut(tween(160)),
    ) { content(last) }
}

// 初回

@Composable
fun SetupScreen(model: AppModel) {
    val p = LocalPalette.current
    FillColumn(Modifier.topGlow(520.dp).safeDrawingPadding().padding(horizontal = 24.dp)) {
        Spacer(Modifier.weight(1f).heightIn(min = 96.dp))
        GlowRing(112.dp) { MarkImage(50.dp) }
        Text(stringResource(R.string.setup_title), Modifier.padding(top = 48.dp), color = p.text, style = Type.title, textAlign = TextAlign.Center)
        Text(
            stringResource(R.string.setup_text),
            Modifier.padding(top = 10.dp), color = p.muted, style = Type.sub, textAlign = TextAlign.Center,
        )
        Spacer(Modifier.weight(1f).heightIn(min = 28.dp))
        Column(Modifier.fillMaxWidth(), verticalArrangement = Arrangement.spacedBy(18.dp)) {
            Feature(Icons.Outlined.Fingerprint, stringResource(R.string.feature_no_master_title), stringResource(R.string.unlock_methods))
            Feature(Icons.Outlined.Memory, stringResource(R.string.feature_device_title), stringResource(R.string.feature_device_text))
            Feature(Icons.Outlined.SwapHoriz, stringResource(R.string.feature_recovery_title), stringResource(R.string.feature_recovery_text))
        }
        Spacer(Modifier.weight(1f).heightIn(min = 28.dp))
        PrimaryButton(if (model.busy) stringResource(R.string.preparing) else stringResource(R.string.get_started), enabled = !model.busy, loading = model.busy) { model.create() }
        Spacer(Modifier.height(16.dp))
    }
}

/** 画面いっぱいの縦並び。文字が大きくて収まらないときは、切れずに上下に動かせる。 */
@Composable
private fun FillColumn(modifier: Modifier = Modifier, content: @Composable ColumnScope.() -> Unit) {
    BoxWithConstraints(modifier.fillMaxSize()) {
        Column(
            Modifier.fillMaxWidth().verticalScroll(rememberScrollState()).heightIn(min = maxHeight).height(IntrinsicSize.Min),
            horizontalAlignment = Alignment.CenterHorizontally, content = content,
        )
    }
}

@Composable
private fun Feature(icon: ImageVector, title: String, text: String) {
    val p = LocalPalette.current
    Row(horizontalArrangement = Arrangement.spacedBy(14.dp), verticalAlignment = Alignment.CenterVertically) {
        Box(Modifier.size(40.dp).clip(RoundedCornerShape(11.dp)).background(p.brandSoft).border(1.dp, p.brandLine.copy(alpha = 0.18f), RoundedCornerShape(11.dp)), contentAlignment = Alignment.Center) {
            Icon(icon, null, tint = p.accent, modifier = Modifier.size(21.dp))
        }
        Column(verticalArrangement = Arrangement.spacedBy(2.dp)) {
            Text(title, color = p.text, style = Type.sub, fontWeight = FontWeight.SemiBold)
            Text(text, color = p.muted, style = Type.foot)
        }
    }
}

@Composable
fun SharesScreen(model: AppModel, info: RecoveryInfo) {
    val p = LocalPalette.current
    var confirmed by rememberSaveable { mutableStateOf(false) }
    val haptics = rememberHaptics()
    Column(Modifier.fillMaxSize().topGlow(300.dp, 0.5f).safeDrawingPadding()) {
        Column(
            Modifier.weight(1f).verticalScroll(rememberScrollState()).padding(horizontal = 20.dp).padding(top = 20.dp, bottom = 12.dp),
            verticalArrangement = Arrangement.spacedBy(16.dp),
        ) {
            Text(stringResource(R.string.shares_title), color = p.text, style = Type.title)
            Text(stringResource(R.string.shares_text), color = p.muted, style = Type.sub)
            Row(
                Modifier.fillMaxWidth().clip(RoundedCornerShape(14.dp)).background(p.warn.copy(alpha = 0.12f)).border(1.dp, p.warn.copy(alpha = 0.25f), RoundedCornerShape(14.dp)).padding(12.dp),
                horizontalArrangement = Arrangement.spacedBy(10.dp),
            ) {
                Icon(Icons.Filled.Warning, null, tint = p.warn, modifier = Modifier.padding(top = 1.dp).size(18.dp))
                Text(stringResource(R.string.shares_warning), Modifier.weight(1f), color = p.warn, style = Type.foot, fontWeight = FontWeight.Medium)
            }
            info.manual.forEachIndexed { index, share ->
                Column(
                    Modifier.fillMaxWidth().clip(RoundedCornerShape(14.dp)).background(p.surface).border(1.dp, p.line, RoundedCornerShape(14.dp)).padding(14.dp),
                    verticalArrangement = Arrangement.spacedBy(8.dp),
                ) {
                    Text(stringResource(R.string.share_n_of, index + 1, info.manual.size), color = p.faint, style = Type.label)
                    SelectionContainer { Text(share, color = p.text, style = Type.sub, fontFamily = FontFamily.Monospace) }
                }
            }
        }
        Column(Modifier.background(p.bg).padding(horizontal = 20.dp, vertical = 12.dp), verticalArrangement = Arrangement.spacedBy(12.dp)) {
            Row(
                Modifier.fillMaxWidth().clip(RoundedCornerShape(12.dp))
                    .toggleable(confirmed, role = Role.Switch) { haptics.tick(); confirmed = it }.padding(vertical = 4.dp),
                verticalAlignment = Alignment.CenterVertically,
            ) {
                Text(stringResource(R.string.shares_confirm), Modifier.weight(1f).padding(end = 12.dp), color = p.text, style = Type.sub)
                Switch(confirmed, null, colors = SwitchDefaults.colors(checkedTrackColor = p.accent, checkedThumbColor = p.onBrand, checkedBorderColor = p.brand, uncheckedTrackColor = p.fill, uncheckedThumbColor = p.muted, uncheckedBorderColor = p.line))
            }
            PrimaryButton(stringResource(R.string.continue_), enabled = confirmed) {
                model.go(Screen.List)
                model.refresh()
            }
        }
    }
}

// 解錠・復旧

@Composable
fun LockedScreen(model: AppModel, approval: ApprovalModel) {
    val p = LocalPalette.current
    Box(Modifier.fillMaxSize().topGlow(560.dp).safeDrawingPadding()) {
        Box(Modifier.align(Alignment.TopEnd).padding(8.dp)) { ApprovalButton(approval) }
        FillColumn(Modifier.padding(horizontal = 24.dp)) {
            Spacer(Modifier.weight(1f).heightIn(min = 104.dp))
            GlowRing(112.dp) { MarkImage(50.dp) }
            Text(stringResource(R.string.locked_title), Modifier.padding(top = 46.dp), color = p.text, style = Type.title, textAlign = TextAlign.Center)
            Text(stringResource(R.string.unlock_methods), Modifier.padding(top = 8.dp), color = p.muted, style = Type.sub, textAlign = TextAlign.Center)
            Spacer(Modifier.weight(1f).heightIn(min = 28.dp))
            PrimaryButton(if (model.busy) stringResource(R.string.waiting_verification) else stringResource(R.string.unlock), icon = Icons.Outlined.Fingerprint, enabled = !model.busy, loading = model.busy) { model.unlock() }
            Spacer(Modifier.height(6.dp))
            LinkButton(stringResource(R.string.recover_link)) { model.go(Screen.Recover) }
            Spacer(Modifier.height(10.dp))
        }
    }
}

@Composable
fun RecoverScreen(model: AppModel) {
    val p = LocalPalette.current
    var first by remember { mutableStateOf("") }
    var second by remember { mutableStateOf("") }
    BackHandler { model.go(Screen.Locked) }
    Column(Modifier.fillMaxSize().topGlow(300.dp, 0.5f).safeDrawingPadding()) {
        TopBar(stringResource(R.string.recover_title), leading = { BarButton(Icons.AutoMirrored.Outlined.ArrowBack, stringResource(R.string.back)) { model.go(Screen.Locked) } })
        Column(
            Modifier.weight(1f).verticalScroll(rememberScrollState()).padding(horizontal = 20.dp).padding(top = 8.dp, bottom = 16.dp),
            verticalArrangement = Arrangement.spacedBy(16.dp),
        ) {
            Text(stringResource(R.string.recover_text), color = p.text, style = Type.sub)
            Column(verticalArrangement = Arrangement.spacedBy(8.dp)) {
                Bullet(stringResource(R.string.recover_bullet_old))
                Bullet(stringResource(R.string.recover_bullet_new))
            }
            ShareField(stringResource(R.string.share_first), stringResource(R.string.share_hint), first) { first = it }
            ShareField(stringResource(R.string.share_second), stringResource(R.string.share_second_hint), second) { second = it }
        }
        Box(Modifier.padding(horizontal = 20.dp).padding(top = 8.dp, bottom = 16.dp)) {
            PrimaryButton(if (model.busy) stringResource(R.string.recovering) else stringResource(R.string.recover_action), enabled = !model.busy && first.isNotBlank(), loading = model.busy) { model.recover(listOf(first, second)) }
        }
    }
}

/** 復旧断片の入力欄。変換や先頭の大文字化はしない。 */
@Composable
private fun ShareField(label: String, placeholder: String, value: String, change: (String) -> Unit) {
    val p = LocalPalette.current
    val shape = RoundedCornerShape(14.dp)
    Column(verticalArrangement = Arrangement.spacedBy(7.dp)) {
        Text(label, Modifier.padding(start = 6.dp), color = p.faint, style = Type.label)
        Box(Modifier.fillMaxWidth().clip(shape).background(p.surface).border(1.dp, p.line, shape).heightIn(min = 52.dp).padding(horizontal = 14.dp, vertical = 14.dp)) {
            if (value.isEmpty()) Text(placeholder, color = p.faint, style = Type.body)
            BasicTextField(
                value, change, Modifier.fillMaxWidth().semantics { contentDescription = label },
                textStyle = Type.body.copy(color = p.text, fontFamily = FontFamily.Monospace), cursorBrush = SolidColor(p.accent), maxLines = 4,
                keyboardOptions = KeyboardOptions(capitalization = KeyboardCapitalization.None, autoCorrectEnabled = false, keyboardType = KeyboardType.Ascii),
            )
        }
    }
}

/** 画面の上の帯。題名を中央に、左右に操作を置く。 */
@Composable
fun TopBar(title: String, leading: @Composable () -> Unit = {}, trailing: @Composable () -> Unit = {}) {
    val p = LocalPalette.current
    Box(Modifier.fillMaxWidth().heightIn(min = 56.dp).padding(horizontal = 8.dp)) {
        Box(Modifier.align(Alignment.CenterStart)) { leading() }
        Text(
            title, Modifier.align(Alignment.Center).padding(horizontal = 96.dp).semantics { heading() }, color = p.text, style = Type.heading, fontWeight = FontWeight.Bold,
            maxLines = 1, overflow = TextOverflow.Ellipsis, textAlign = TextAlign.Center,
        )
        Box(Modifier.align(Alignment.CenterEnd)) { trailing() }
    }
}
