package com.moontechnica.nohack

import androidx.activity.compose.BackHandler
import androidx.compose.foundation.background
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Box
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
import androidx.compose.material3.OutlinedTextField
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
            Screen.List -> ListScreen(model, approval)
        }
        // パソコンの承認。Vault を解錠していなくても使える。
        if (approval.sheet) ApprovalScreen(approval, shared)

        Column(
            Modifier.align(Alignment.BottomCenter).safeDrawingPadding().padding(horizontal = 16.dp, vertical = 8.dp),
            verticalArrangement = Arrangement.spacedBy(8.dp),
        ) {
            model.error?.let { Toast(it, isError = true) { model.error = null } }
            model.notice?.let { Toast(it, isError = false) }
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

// 初回

@Composable
fun SetupScreen(model: AppModel) {
    val p = LocalPalette.current
    Column(Modifier.fillMaxSize().safeDrawingPadding().padding(horizontal = 24.dp).padding(bottom = 16.dp), horizontalAlignment = Alignment.CenterHorizontally) {
        Spacer(Modifier.weight(1f))
        BrandMark()
        Text("鍵は、あなたの端末だけに。", Modifier.padding(top = 28.dp), color = p.text, style = Type.title)
        Text(
            "パスワードもパスキーも、指紋や顔で守ります。\n運営元にも、AI にも預けません。",
            Modifier.padding(top = 10.dp), color = p.muted, style = Type.sub, textAlign = TextAlign.Center,
        )
        Spacer(Modifier.weight(1f))
        Column(Modifier.fillMaxWidth(), verticalArrangement = Arrangement.spacedBy(18.dp)) {
            Feature(Icons.Outlined.Fingerprint, "専用のパスワードはありません", "指紋や顔、または端末の画面ロックで解除します。")
            Feature(Icons.Outlined.Memory, "鍵はこの端末の中だけ", "端末の鍵ストアで守り、外には出しません。")
            Feature(Icons.Outlined.SwapHoriz, "機種変更にも備える", "復旧断片を控えて、別々の場所に保管します。")
        }
        Spacer(Modifier.weight(1f))
        PrimaryButton(if (model.busy) "準備しています…" else "始める", enabled = !model.busy) { model.create() }
    }
}

@Composable
private fun Feature(icon: ImageVector, title: String, text: String) {
    val p = LocalPalette.current
    Row(horizontalArrangement = Arrangement.spacedBy(14.dp)) {
        Icon(icon, null, tint = p.accent, modifier = Modifier.padding(top = 2.dp).size(26.dp))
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
    Column(Modifier.fillMaxSize().safeDrawingPadding()) {
        Column(
            Modifier.weight(1f).verticalScroll(rememberScrollState()).padding(horizontal = 20.dp).padding(top = 20.dp, bottom = 12.dp),
            verticalArrangement = Arrangement.spacedBy(16.dp),
        ) {
            Text("復旧断片を控えてください", color = p.text, style = Type.title)
            Text("端末を失ったときは、この断片で復旧します。別々の場所に保管してください。", color = p.muted, style = Type.sub)
            Row(
                Modifier.fillMaxWidth().clip(RoundedCornerShape(12.dp)).background(p.warn.copy(alpha = 0.13f)).padding(12.dp),
                horizontalArrangement = Arrangement.spacedBy(10.dp),
            ) {
                Icon(Icons.Filled.Warning, null, tint = p.warn, modifier = Modifier.size(18.dp))
                Text("この画面を閉じると、二度と表示できません。", color = p.warn, style = Type.foot, fontWeight = FontWeight.Medium)
            }
            info.manual.forEachIndexed { index, share ->
                Column(
                    Modifier.fillMaxWidth().clip(RoundedCornerShape(14.dp)).background(p.surface).padding(14.dp),
                    verticalArrangement = Arrangement.spacedBy(8.dp),
                ) {
                    Text("断片 ${index + 1} / ${info.manual.size}", color = p.muted, style = Type.foot, fontWeight = FontWeight.SemiBold)
                    SelectionContainer { Text(share, color = p.text, style = Type.foot, fontFamily = FontFamily.Monospace) }
                }
            }
        }
        Column(Modifier.background(p.bg).padding(horizontal = 20.dp, vertical = 12.dp), verticalArrangement = Arrangement.spacedBy(12.dp)) {
            Row(verticalAlignment = Alignment.CenterVertically) {
                Text("全て控えて、別々の場所に保管します", Modifier.weight(1f), color = p.text, style = Type.sub)
                Switch(confirmed, { confirmed = it }, colors = SwitchDefaults.colors(checkedTrackColor = p.accent, checkedThumbColor = p.surface, uncheckedTrackColor = p.fill, uncheckedThumbColor = p.muted, uncheckedBorderColor = p.line))
            }
            PrimaryButton("続ける", enabled = confirmed) {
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
    Box(Modifier.fillMaxSize().safeDrawingPadding()) {
        Box(Modifier.align(Alignment.TopEnd).padding(8.dp)) { ApprovalButton(approval) }
        Column(Modifier.fillMaxSize().padding(horizontal = 24.dp).padding(bottom = 16.dp), horizontalAlignment = Alignment.CenterHorizontally) {
            Spacer(Modifier.weight(1f))
            IconBadge(Icons.Outlined.Lock)
            Text("ロックされています", Modifier.padding(top = 22.dp), color = p.text, style = Type.title)
            Text("指紋や顔、または端末の画面ロックで解除します。", Modifier.padding(top = 8.dp), color = p.muted, style = Type.sub, textAlign = TextAlign.Center)
            Spacer(Modifier.weight(1f))
            PrimaryButton(if (model.busy) "本人確認を待っています…" else "ロックを解除", icon = Icons.Outlined.Fingerprint, enabled = !model.busy) { model.unlock() }
            Spacer(Modifier.height(6.dp))
            LinkButton("解除できないときは復旧断片で復旧") { model.go(Screen.Recover) }
        }
    }
}

@Composable
fun RecoverScreen(model: AppModel) {
    val p = LocalPalette.current
    var first by remember { mutableStateOf("") }
    var second by remember { mutableStateOf("") }
    BackHandler { model.go(Screen.Locked) }
    Column(Modifier.fillMaxSize().safeDrawingPadding()) {
        TopBar("復旧", leading = { LinkButton("戻る") { model.go(Screen.Locked) } })
        Column(
            Modifier.weight(1f).verticalScroll(rememberScrollState()).padding(horizontal = 20.dp, vertical = 8.dp),
            verticalArrangement = Arrangement.spacedBy(14.dp),
        ) {
            Text(
                "復旧断片で Vault を開き直し、この端末の新しい鍵に結び付けます。完了すると古い断片は使えなくなり、新しい断片が発行されます。",
                color = p.muted, style = Type.foot,
            )
            OutlinedTextField(first, { first = it }, Modifier.fillMaxWidth(), label = { Text("1 個目（nhr1-…）") }, shape = RoundedCornerShape(12.dp))
            OutlinedTextField(second, { second = it }, Modifier.fillMaxWidth(), label = { Text("2 個目（この端末に残っていれば不要）") }, shape = RoundedCornerShape(12.dp))
        }
        Box(Modifier.padding(horizontal = 20.dp, vertical = 12.dp)) {
            PrimaryButton(if (model.busy) "復旧しています…" else "復旧する", enabled = !model.busy && first.isNotBlank()) { model.recover(listOf(first, second)) }
        }
    }
}

/** 画面の上の帯。題名を中央に、左右に操作を置く。 */
@Composable
fun TopBar(title: String, leading: @Composable () -> Unit = {}, trailing: @Composable () -> Unit = {}) {
    val p = LocalPalette.current
    Box(Modifier.fillMaxWidth().height(52.dp).padding(horizontal = 8.dp)) {
        Box(Modifier.align(Alignment.CenterStart)) { leading() }
        Text(title, Modifier.align(Alignment.Center), color = p.text, style = Type.heading)
        Box(Modifier.align(Alignment.CenterEnd)) { trailing() }
    }
}
