package com.moontechnica.nohack

import androidx.compose.material3.LocalTextStyle
import androidx.compose.ui.text.style.LineBreak
import android.text.format.DateUtils
import androidx.activity.compose.BackHandler
import androidx.compose.foundation.background
import androidx.compose.foundation.border
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Box
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.ColumnScope
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.offset
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.safeDrawingPadding
import androidx.compose.foundation.layout.size
import androidx.compose.foundation.layout.sizeIn
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.shape.CircleShape
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.foundation.verticalScroll
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.filled.GppMaybe
import androidx.compose.material.icons.filled.VerifiedUser
import androidx.compose.material.icons.outlined.ContentPaste
import androidx.compose.material.icons.outlined.Description
import androidx.compose.material.icons.outlined.Devices
import androidx.compose.material.icons.outlined.Fingerprint
import androidx.compose.material.icons.outlined.Info
import androidx.compose.material.icons.outlined.Laptop
import androidx.compose.material.icons.outlined.Lock
import androidx.compose.material.icons.outlined.QrCodeScanner
import androidx.compose.material.icons.outlined.Schedule
import androidx.compose.material.icons.outlined.SmartToy
import androidx.compose.material.icons.outlined.VerifiedUser
import androidx.compose.material.icons.outlined.WarningAmber
import androidx.compose.material3.Icon
import androidx.compose.material3.Text
import androidx.compose.runtime.Composable
import androidx.compose.runtime.LaunchedEffect
import androidx.compose.runtime.getValue
import androidx.compose.runtime.key
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.produceState
import androidx.compose.runtime.remember
import androidx.compose.runtime.setValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.draw.clip
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.graphics.vector.ImageVector
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.res.pluralStringResource
import androidx.compose.ui.res.stringResource
import androidx.compose.ui.semantics.contentDescription
import androidx.compose.ui.semantics.heading
import androidx.compose.ui.semantics.semantics
import androidx.compose.ui.text.font.FontFamily
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.text.style.TextAlign
import androidx.compose.ui.text.style.TextOverflow
import androidx.compose.ui.unit.dp
import androidx.compose.ui.unit.sp
import kotlinx.coroutines.delay
import uniffi.mobile_core.ScanKind
import uniffi.mobile_core.scanKind
import uniffi.mobile_core.PendingApproval
import uniffi.mobile_core.siteName

/**
 * 承認を待つ 1 件の見せ方。パソコンの依頼（PendingApproval）と、鍵を分けて持つ側の依頼（DecryptRequest）を同じ形で出す。
 * `headline` はサイト名を入れた見出し（「github.com に / ログインしようとしています」）。
 * `purpose` は AI エージェントが申告した作業の説明（なければ空）。
 */
class RequestUi(
    val key: String,
    val agent: Boolean,
    val headline: String,
    val purpose: String,
    val secondsLeft: Int?,
    val enabled: Boolean,
    val deny: () -> Unit,
    val approve: () -> Unit,
    val rows: @Composable ColumnScope.() -> Unit,
    val extra: (@Composable ColumnScope.() -> Unit)? = null,
)

/** 承認の画面。Vault を解錠していなくても使える。 */
@Composable
fun ApprovalScreen(approval: ApprovalModel, shared: SharedModel) {
    val p = LocalPalette.current
    var scanning by remember { mutableStateOf(false) }
    var confirmUnpair by remember { mutableStateOf(false) }

    if (scanning) {
        Box(Modifier.fillMaxSize().background(Color.Black)) {
            QrScannerScreen(
                // 登録の QR と、「スマートフォンから復旧」の QR のどちらも読める。種類はコアが見分ける。
                onScan = { approval.scanned(it); scanning = false },
                cancel = { scanning = false },
                // 版の違う QR（nhq1- など）もここでは通す。共通コアが「両方のアプリを更新する」案内を返す。
                accepts = { scanKind(it) != ScanKind.UNKNOWN },
                title = stringResource(R.string.scan_pc_qr),
                hint = stringResource(R.string.scan_pc_qr_hint),
                wrongHint = stringResource(R.string.wrong_pair_qr),
            )
        }
        return
    }
    BackHandler { approval.sheet = false }

    // 返事を待っているもの（パソコンの操作・鍵を分けて持つ側の依頼・構成の提案）。いちばん上に並べる。
    val proposal = shared.stage is SharedStage.Proposal
    val requests = approval.pending.map { item -> key(item.requestId) { pendingUi(approval, item) } } +
        shared.requests.map { request -> key(request.id) { sharedRequestUi(shared, request) } }
    val waiting = requests.size + if (proposal) 1 else 0
    // 1 件だけなら、その依頼を画面の主役にする（光る輪・大きな見出し・下に固定したボタン）。
    val focus = if (waiting == 1 && requests.size == 1) requests[0] else null
    // 並びが変わった直後（別の依頼に入れ替わった・件数が変わった）は、ボタンを 1 秒だけ止める。
    // 押そうとした瞬間に、同じ場所のボタンが別の依頼のものに替わっても、押し間違えないようにする。
    val order = requests.map { it.key }
    var settledOrder by remember { mutableStateOf(order) }
    LaunchedEffect(order) {
        if (settledOrder != order) {
            delay(1000)
            settledOrder = order
        }
    }
    val settled = settledOrder == order

    Column(Modifier.fillMaxSize().background(p.bg).topGlow(if (focus != null) 560.dp else 360.dp, if (focus != null) 1f else 0.6f).safeDrawingPadding()) {
        TopBar(stringResource(R.string.approvals_title), trailing = { CloseButton { approval.sheet = false } })
        Column(
            Modifier.weight(1f).verticalScroll(rememberScrollState()).padding(horizontal = 20.dp).padding(top = 4.dp, bottom = 28.dp),
            verticalArrangement = Arrangement.spacedBy(16.dp),
        ) {
            if (focus != null) {
                RequestHero(focus)
            } else if (waiting > 0) {
                SectionLabel(stringResource(R.string.pending_count, waiting))
                SharedProposal(shared)
                requests.forEach { RequestCard(it, settled) }
            }
            val restoring = approval.restore != RestoreStage.None
            // 新しいパソコンへの復旧の途中は、それだけを出す。
            if (restoring) RestoreCard(approval)
            else when (val state = approval.state) {
                PairState.Unpaired -> {
                    if (waiting == 0) {
                        Hero(Icons.Outlined.Devices, stringResource(R.string.unpaired_title), stringResource(R.string.unpaired_text))
                    }
                    CardBox {
                        Column(verticalArrangement = Arrangement.spacedBy(10.dp)) {
                            Bullet(stringResource(R.string.pair_step1), "1")
                            Bullet(stringResource(R.string.pair_step2), "2")
                            Bullet(stringResource(R.string.pair_step3), "3")
                        }
                        PrimaryButton(
                            if (approval.busy) stringResource(R.string.connecting_pc) else stringResource(R.string.scan_pc_qr),
                            icon = Icons.Outlined.QrCodeScanner, enabled = !approval.busy && approval.available, loading = approval.busy,
                        ) { scanning = true }
                        SecondaryButton(stringResource(R.string.paste_pc_code), icon = Icons.Outlined.ContentPaste, enabled = !approval.busy && approval.available) { approval.paste() }
                    }
                }
                is PairState.Pairing -> {
                    CardBox(align = Alignment.CenterHorizontally) {
                        if (state.sas != null) {
                            Text(stringResource(R.string.check_number), color = p.text, style = Type.heading, fontWeight = FontWeight.Bold, textAlign = TextAlign.Center)
                            CodeBox(state.sas, 40.dp, Modifier.semantics { contentDescription = state.sas.toList().joinToString(" ") }, spacing = 4.dp)
                            Text(stringResource(R.string.check_number_text), color = p.muted, style = Type.sub, textAlign = TextAlign.Center)
                        }
                        WaitingRow(stringResource(R.string.waiting_pc_confirm))
                    }
                    LinkButton(stringResource(R.string.pairing_cancel), Modifier.fillMaxWidth(), color = p.danger) { approval.unpair() }
                }
                PairState.Paired -> if (waiting == 0) {
                    Hero(Icons.Filled.VerifiedUser, stringResource(R.string.no_pending_title), stringResource(R.string.no_pending_text))
                }
            }
            approval.message?.let { Notice(it) }

            val paired = approval.state == PairState.Paired
            if (paired || shared.stage == SharedStage.Ready) SectionLabel(stringResource(R.string.device_roles), Modifier.padding(top = 8.dp))
            if (paired && !restoring) {
                StatusRow(Icons.Outlined.Laptop, stringResource(R.string.role_approve_title), stringResource(R.string.role_approve_text)) {
                    LinkButton(stringResource(R.string.unpair), color = p.danger) { confirmUnpair = true }
                }
            }
            SharedStatus(shared)
            // パソコンの復旧の備え（預かっているもの）と、新しいパソコンへの復旧の入り口。
            if (!restoring && (paired || approval.guardStatus?.holding == true)) {
                GuardCard(approval) { scanning = true }
            }
        }
        // 主役の依頼は、残り時間とボタンを下に固定する。
        if (focus != null) {
            Column(Modifier.padding(horizontal = 20.dp).padding(top = 10.dp, bottom = 14.dp), verticalArrangement = Arrangement.spacedBy(12.dp)) {
                focus.secondsLeft?.let { Countdown(it) }
                DecisionButtons(stringResource(R.string.approve), enabled = focus.enabled && settled, onDeny = focus.deny, onApprove = focus.approve)
            }
        }
    }

    if (confirmUnpair) {
        Confirm(stringResource(R.string.confirm_unpair), stringResource(R.string.confirm_unpair_text), stringResource(R.string.unpair), { confirmUnpair = false }) { approval.unpair() }
    }
}

/** 主役の依頼。依頼元の札、光る輪の中の印、サイト名を入れた見出し、中身のカード。 */
@Composable
private fun RequestHero(ui: RequestUi) {
    val p = LocalPalette.current
    Column(Modifier.fillMaxWidth(), horizontalAlignment = Alignment.CenterHorizontally) {
        SourceTag(ui.agent, Modifier.padding(top = 4.dp))
        Box(Modifier.padding(top = 40.dp)) { GlowRing(112.dp) { MarkImage(50.dp) } }
        Headline(ui, Modifier.padding(top = 38.dp), big = true)
        Text(
            stringResource(R.string.request_hint), Modifier.padding(top = 8.dp, start = 8.dp, end = 8.dp),
            color = p.muted, fontSize = 14.5.sp, lineHeight = 23.sp, fontWeight = FontWeight.Medium, textAlign = TextAlign.Center,
        )
        if (ui.purpose.isNotEmpty()) PurposeNote(ui.purpose, Modifier.padding(top = 24.dp))
        RequestRows(ui, Modifier.padding(top = if (ui.purpose.isNotEmpty()) 12.dp else 24.dp))
    }
}

/** 何件も届いているときの、1 件ぶんのカード。 */
@Composable
private fun RequestCard(ui: RequestUi, settled: Boolean) {
    CardBox(spacing = 0.dp, padding = 0.dp) {
        Column(Modifier.padding(start = 16.dp, end = 16.dp, top = 16.dp, bottom = 6.dp), verticalArrangement = Arrangement.spacedBy(10.dp)) {
            SourceTag(ui.agent)
            Headline(ui, big = false)
            if (ui.purpose.isNotEmpty()) PurposeNote(ui.purpose, Modifier.padding(top = 2.dp, bottom = 4.dp))
        }
        ui.rows(this)
        Column(Modifier.padding(start = 16.dp, end = 16.dp, top = 4.dp, bottom = 16.dp), verticalArrangement = Arrangement.spacedBy(12.dp)) {
            ui.extra?.invoke(this)
            ui.secondsLeft?.let { Countdown(it) }
            DecisionButtons(stringResource(R.string.approve), enabled = ui.enabled && settled, onDeny = ui.deny, onApprove = ui.approve)
        }
    }
}

/** 見出し。サイト名を入れる（「github.com に / ログインしようとしています」「Sign in to github.com?」）。 */
@Composable
private fun Headline(ui: RequestUi, modifier: Modifier = Modifier, big: Boolean) {
    val p = LocalPalette.current
    Text(
        ui.headline, modifier.fillMaxWidth().semantics { heading() }, color = p.text,
        fontSize = if (big) 25.sp else 19.sp, lineHeight = if (big) 34.sp else 26.sp, fontWeight = FontWeight.Bold,
        textAlign = if (big) TextAlign.Center else TextAlign.Start,
        // 文節で折り返す（「ま / す」のように、言葉の途中や最後の 1 文字だけが次の行に落ちないように）。
        style = LocalTextStyle.current.copy(
            lineBreak = LineBreak(LineBreak.Strategy.Simple, LineBreak.Strictness.Strict, LineBreak.WordBreak.Phrase),
        ),
    )
}

/** 中身のカード（主役のとき）、またはカードの中の行（何件もあるとき）。 */
@Composable
private fun RequestRows(ui: RequestUi, modifier: Modifier = Modifier) {
    Column(modifier.fillMaxWidth(), verticalArrangement = Arrangement.spacedBy(12.dp)) {
        CardBox(spacing = 0.dp, padding = 0.dp) { ui.rows(this) }
        ui.extra?.invoke(this)
    }
}

/**
 * AI エージェントが申告した作業の説明。引用の箱に入れ、AI の申告であることを添える（確かめる手段はない）。
 * 文面はコアで整えてある（制御文字を除き、200 字まで）。
 */
@Composable
fun PurposeNote(purpose: String, modifier: Modifier = Modifier) {
    val p = LocalPalette.current
    val shape = RoundedCornerShape(14.dp)
    Column(
        modifier.fillMaxWidth().clip(shape).background(p.brand.copy(alpha = 0.06f)).border(1.dp, p.brand.copy(alpha = 0.18f), shape)
            .semantics(mergeDescendants = true) { }.padding(horizontal = 14.dp, vertical = 12.dp),
        verticalArrangement = Arrangement.spacedBy(6.dp),
    ) {
        Row(verticalAlignment = Alignment.CenterVertically) {
            Icon(Icons.Outlined.SmartToy, null, tint = p.accent, modifier = Modifier.size(15.dp))
            Text(
                stringResource(R.string.purpose_caption), Modifier.weight(1f).padding(start = 6.dp, end = 8.dp), color = p.accent,
                fontSize = 13.sp, lineHeight = 18.sp, fontWeight = FontWeight.SemiBold, maxLines = 1, overflow = TextOverflow.Ellipsis,
            )
            Text(stringResource(R.string.purpose_reported), color = p.faint, fontSize = 12.sp, lineHeight = 16.sp, maxLines = 1)
        }
        Text(purpose, color = p.text, fontSize = 15.sp, lineHeight = 22.sp)
    }
}

/** 残り時間。最後の 10 秒は赤にする。 */
/**
 * このスマートフォンが預かっている、パソコンの復旧の備え。新しいパソコンへの復旧の入り口も、ここに置く。
 * 利用者が保存するもの・書き写すものはない。
 */
@Composable
private fun GuardCard(approval: ApprovalModel, scan: () -> Unit) {
    val p = LocalPalette.current
    val status = approval.guardStatus
    // いまのパソコンの分を預かっているか（登録していないときは、預かっているものがあれば真）。
    val holding = status != null && status.holding && (status.currentComputer || approval.state != PairState.Paired)
    val detail = if (status == null || !holding) {
        stringResource(R.string.guard_waiting_text)
    } else {
        val lines = mutableListOf(stringResource(if (status.place == "cloud") R.string.guard_place_cloud else R.string.guard_place_device))
        if (status.updatedAtMs > 0uL) {
            val at = DateUtils.formatDateTime(
                LocalContext.current, status.updatedAtMs.toLong(),
                DateUtils.FORMAT_SHOW_DATE or DateUtils.FORMAT_SHOW_TIME or DateUtils.FORMAT_ABBREV_MONTH,
            )
            lines += stringResource(R.string.guard_updated, at)
        }
        if (!status.backup) lines += stringResource(R.string.guard_no_backup)
        lines.joinToString("\n")
    }
    SectionLabel(stringResource(R.string.guard_section), Modifier.padding(top = 8.dp))
    CardBox(spacing = 12.dp) {
        Row(Modifier.fillMaxWidth().semantics(mergeDescendants = true) { }, verticalAlignment = Alignment.Top) {
            Box(Modifier.size(36.dp).clip(RoundedCornerShape(10.dp)).background(if (holding) p.brandSoft else p.fill), contentAlignment = Alignment.Center) {
                Icon(if (holding) Icons.Filled.VerifiedUser else Icons.Outlined.Schedule, null, tint = if (holding) p.accent else p.muted, modifier = Modifier.size(20.dp))
            }
            Column(Modifier.weight(1f).padding(start = 12.dp), verticalArrangement = Arrangement.spacedBy(2.dp)) {
                Text(stringResource(if (holding) R.string.guard_holding else R.string.guard_waiting), color = p.text, style = Type.sub, fontWeight = FontWeight.SemiBold)
                Text(detail, color = p.muted, style = Type.foot)
            }
        }
        SecondaryButton(stringResource(R.string.restore_entry), icon = Icons.Outlined.QrCodeScanner, enabled = !approval.busy && approval.available, onClick = scan)
        SecondaryButton(stringResource(R.string.paste_pc_code), icon = Icons.Outlined.ContentPaste, enabled = !approval.busy && approval.available) { approval.paste() }
        Text(stringResource(R.string.restore_entry_text), color = p.faint, style = Type.foot)
    }
}

/** 新しいパソコンへの復旧。番号を見比べ、本人確認をして、預かっている復旧の備えを送る。 */
@Composable
private fun RestoreCard(approval: ApprovalModel) {
    val p = LocalPalette.current
    SectionLabel(stringResource(R.string.restore_title))
    when (val stage = approval.restore) {
        RestoreStage.None -> {}
        RestoreStage.Joining -> CardBox { WaitingRow(stringResource(R.string.restore_joining)) }
        is RestoreStage.Confirm, is RestoreStage.Sending -> {
            val sas = if (stage is RestoreStage.Confirm) stage.sas else (stage as RestoreStage.Sending).sas
            CardBox(align = Alignment.CenterHorizontally) {
                Text(stringResource(R.string.restore_same_number), color = p.text, style = Type.heading, fontWeight = FontWeight.Bold, textAlign = TextAlign.Center)
                CodeBox(sas, 40.dp, Modifier.semantics { contentDescription = sas.toList().joinToString(" ") }, spacing = 4.dp)
                Text(stringResource(R.string.restore_same_number_text), color = p.muted, style = Type.sub, textAlign = TextAlign.Center)
                if (stage is RestoreStage.Sending) {
                    WaitingRow(stringResource(R.string.restore_sending))
                } else {
                    PrimaryButton(stringResource(R.string.restore_confirm), icon = Icons.Outlined.Fingerprint, enabled = !approval.busy) { approval.confirmRestore() }
                }
            }
            if (stage is RestoreStage.Confirm) {
                LinkButton(stringResource(R.string.restore_cancel_mismatch), Modifier.fillMaxWidth(), color = p.danger, enabled = !approval.busy) { approval.endRestore() }
            }
        }
        RestoreStage.WaitingComputer -> {
            CardBox {
                Text(stringResource(R.string.restore_arrived), color = p.text, style = Type.heading, fontWeight = FontWeight.Bold)
                Column(verticalArrangement = Arrangement.spacedBy(10.dp)) {
                    Bullet(stringResource(R.string.restore_step1), "1")
                    Bullet(stringResource(R.string.restore_step2), "2")
                }
                WaitingRow(stringResource(R.string.restore_waiting_pc))
            }
            LinkButton(stringResource(R.string.pairing_cancel), Modifier.fillMaxWidth(), color = p.danger) { approval.endRestore() }
        }
        RestoreStage.Done -> RestoreResult(approval, Icons.Filled.VerifiedUser, p.accent, stringResource(R.string.restore_done), stringResource(R.string.restore_done_text))
        is RestoreStage.Failed -> RestoreResult(
            approval, Icons.Outlined.WarningAmber, p.warn, stringResource(R.string.restore_failed),
            stage.message ?: stringResource(R.string.restore_failed_text),
        )
    }
}

@Composable
private fun RestoreResult(approval: ApprovalModel, icon: ImageVector, tint: Color, title: String, text: String) {
    val p = LocalPalette.current
    CardBox {
        Row(Modifier.fillMaxWidth(), horizontalArrangement = Arrangement.spacedBy(10.dp)) {
            Icon(icon, null, tint = tint, modifier = Modifier.padding(top = 2.dp).size(22.dp))
            Column(Modifier.weight(1f), verticalArrangement = Arrangement.spacedBy(4.dp)) {
                Text(title, color = p.text, style = Type.heading, fontWeight = FontWeight.Bold)
                Text(text, color = p.muted, style = Type.sub)
            }
        }
        SecondaryButton(stringResource(R.string.close)) { approval.endRestore() }
    }
}

@Composable
fun Countdown(left: Int) {
    val p = LocalPalette.current
    val color = if (left <= 10) p.danger else p.faint
    Row(Modifier.fillMaxWidth(), horizontalArrangement = Arrangement.Center, verticalAlignment = Alignment.CenterVertically) {
        Icon(Icons.Outlined.Schedule, null, tint = color, modifier = Modifier.size(15.dp))
        Text(pluralStringResource(R.plurals.auto_deny_in, left, left), Modifier.padding(start = 6.dp), color = color, style = Type.foot, fontWeight = FontWeight.Medium)
    }
}

/** 中央寄せの案内（未登録・空の状態）。 */
@Composable
private fun Hero(icon: ImageVector, title: String, text: String) {
    val p = LocalPalette.current
    Column(Modifier.fillMaxWidth().padding(bottom = 8.dp), horizontalAlignment = Alignment.CenterHorizontally) {
        Box(Modifier.padding(top = 40.dp)) { GlowRing(96.dp) { Icon(icon, null, tint = p.accent, modifier = Modifier.size(40.dp)) } }
        Text(title, Modifier.padding(top = 36.dp), color = p.text, fontSize = 22.sp, lineHeight = 31.sp, fontWeight = FontWeight.Bold, textAlign = TextAlign.Center)
        Text(text, Modifier.padding(top = 6.dp), color = p.muted, style = Type.sub, textAlign = TextAlign.Center)
    }
}

/** 結果や失敗の知らせ。 */
@Composable
fun Notice(text: String) {
    val p = LocalPalette.current
    val shape = RoundedCornerShape(14.dp)
    Row(
        Modifier.fillMaxWidth().clip(shape).background(p.surface).border(1.dp, p.line, shape).padding(horizontal = 14.dp, vertical = 12.dp),
        horizontalArrangement = Arrangement.spacedBy(10.dp),
    ) {
        Icon(Icons.Outlined.Info, null, tint = p.accent, modifier = Modifier.padding(top = 1.dp).size(18.dp))
        Text(text, Modifier.weight(1f), color = p.text, style = Type.foot)
    }
}

/** この端末が担っている役割の 1 行。 */
@Composable
fun StatusRow(icon: ImageVector, title: String, text: String, footer: String? = null, trailing: (@Composable () -> Unit)? = null) {
    val p = LocalPalette.current
    CardBox(spacing = 10.dp, padding = 0.dp) {
        Row(Modifier.fillMaxWidth().padding(start = 16.dp, end = if (trailing != null) 4.dp else 16.dp, top = 12.dp, bottom = if (footer != null) 0.dp else 12.dp), verticalAlignment = Alignment.CenterVertically) {
            Box(Modifier.size(36.dp).clip(RoundedCornerShape(10.dp)).background(p.brandSoft), contentAlignment = Alignment.Center) {
                Icon(icon, null, tint = p.accent, modifier = Modifier.size(20.dp))
            }
            Column(Modifier.weight(1f).padding(start = 12.dp, end = 4.dp), verticalArrangement = Arrangement.spacedBy(1.dp)) {
                Text(title, color = p.text, style = Type.sub, fontWeight = FontWeight.SemiBold)
                Text(text, color = p.muted, style = Type.foot)
            }
            trailing?.invoke()
        }
        if (footer != null) Text(footer, Modifier.padding(start = 16.dp, end = 16.dp, bottom = 14.dp), color = p.faint, style = Type.foot)
    }
}

/** 依頼がどこから来たかの札（丸、緑）。 */
@Composable
fun SourceTag(agent: Boolean, modifier: Modifier = Modifier) {
    val p = LocalPalette.current
    if (agent) Tag(Icons.Outlined.SmartToy, stringResource(R.string.from_agent), p.accent, modifier)
    else Tag(Icons.Outlined.Laptop, stringResource(R.string.from_pc), p.accent, modifier)
}

/** 行: サイト。https でないときは、鍵の代わりに警告の箱と一言を出す。 */
@Composable
fun SiteFact(origin: String) {
    val p = LocalPalette.current
    val secure = origin.trim().lowercase().startsWith("https://")
    FactRow(
        stringResource(R.string.fact_site),
        icon = { if (secure) FactIcon(Icons.Outlined.Lock) else FactIcon(Icons.Outlined.WarningAmber, p.warn, p.warn.copy(alpha = 0.12f)) },
    ) {
        DomainText(origin)
        if (!secure) Text(stringResource(R.string.not_encrypted), color = p.warn, style = Type.foot, fontWeight = FontWeight.Medium)
    }
}

/** 行: 依頼元。 */
@Composable
fun SourceFact(agent: Boolean, name: String, note: String) {
    val p = LocalPalette.current
    FactRow(stringResource(R.string.fact_requested_by), icon = { FactIcon(if (agent) Icons.Outlined.SmartToy else Icons.Outlined.Laptop, Color(0xFFB8C4C8), p.surface3) }) {
        Text(name, color = p.text, fontSize = 15.5.sp, lineHeight = 21.sp, fontWeight = FontWeight.SemiBold, maxLines = 2, overflow = TextOverflow.Ellipsis)
        Text(note, color = p.muted, style = Type.foot)
    }
}

/** 拒否と承認。拒否 : 承認 = 1 : 1.6 で並べ、押したときに小さな手応えを返す。 */
@Composable
fun DecisionButtons(approveText: String, enabled: Boolean, biometric: Boolean = true, onDeny: () -> Unit, onApprove: () -> Unit) {
    val haptics = rememberHaptics()
    Row(Modifier.fillMaxWidth(), horizontalArrangement = Arrangement.spacedBy(10.dp)) {
        SecondaryButton(stringResource(R.string.deny), Modifier.weight(1f), enabled = enabled) { haptics.reject(); onDeny() }
        PrimaryButton(approveText, Modifier.weight(1.6f), icon = if (biometric) Icons.Outlined.Fingerprint else null, enabled = enabled) { haptics.tick(); onApprove() }
    }
}


/** 依頼の種類の見出し（サイト名が分かれば入れる）。くわしい内容は、パソコンが付けた説明をそのまま下に出す。 */
@Composable
fun requestHeadline(op: String, site: String?): String = when (op) {
    "admin" -> stringResource(R.string.headline_admin)
    "fill", "agent_fill" -> if (site != null) stringResource(R.string.headline_sign_in_site, site) else stringResource(R.string.headline_sign_in)
    "agent_signup" -> if (site != null) stringResource(R.string.headline_sign_up_site, site) else stringResource(R.string.headline_sign_up)
    "agent_2fa", "agent_2fa_replace" -> if (site != null) stringResource(R.string.headline_two_factor_site, site) else stringResource(R.string.headline_two_factor)
    "passkey_create" -> if (site != null) stringResource(R.string.headline_passkey_create_site, site) else stringResource(R.string.headline_passkey_create)
    "passkey_get" -> if (site != null) stringResource(R.string.headline_passkey_get_site, site) else stringResource(R.string.headline_passkey_get)
    "open" -> stringResource(R.string.headline_open_item)
    else -> stringResource(R.string.headline_other)
}

/** 期限までの残り秒数。1 秒ごとに数え直す（表示だけ）。 */
@Composable
private fun secondsUntil(expiresAtMs: ULong): Int {
    val left by produceState(remaining(expiresAtMs), expiresAtMs) {
        while (true) {
            value = remaining(expiresAtMs)
            delay(1000)
        }
    }
    return left
}

private fun remaining(expiresAtMs: ULong): Int = ((expiresAtMs.toLong() - System.currentTimeMillis()) / 1000).coerceAtLeast(0).toInt()

/** パソコンからの 1 件。だれが・どのサイトに・何をするかを、行に分けて見せる。 */
@Composable
private fun pendingUi(approval: ApprovalModel, item: PendingApproval): RequestUi {
    val agent = item.op == "agent_fill" || item.op == "agent_signup" || item.op.startsWith("agent_2fa") || item.agent.isNotEmpty()
    // 見出しは登録ドメインだけ（全体はカードの「サイト」に出す）。
    val host = remember(item.origin) { siteName(item.origin) }
    val left = if (item.expiresAtMs > 0u) secondsUntil(item.expiresAtMs) else null
    val p = LocalPalette.current
    return RequestUi(
        key = item.requestId, agent = agent,
        headline = requestHeadline(if (item.kind == "admin") "admin" else item.op, host.takeIf { it.isNotEmpty() }),
        purpose = if (agent) item.purpose.trim() else "",
        secondsLeft = left, enabled = !approval.busy,
        deny = { approval.deny(item) }, approve = { approval.approve(item) },
        rows = {
            if (item.origin.isNotEmpty()) {
                SiteFact(item.origin)
                CardLine()
            }
            // パソコンが付けた説明（署名に含まれる）。省かずに、そのまま出す。
            FactRow(stringResource(R.string.fact_details), icon = { FactIcon(Icons.Outlined.Description, Color(0xFFB8C4C8), p.surface3) }) {
                Text(item.summary, color = p.text, style = Type.sub, fontWeight = FontWeight.Medium)
            }
            CardLine()
            if (agent) SourceFact(true, item.agent.ifEmpty { stringResource(R.string.agent_default_name) }, stringResource(if (item.agent.isNotEmpty()) R.string.agent_name_note else R.string.from_pc_nohack))
            else SourceFact(false, stringResource(R.string.computer), stringResource(R.string.from_pc_nohack))
        },
    )
}

/** 承認の画面を開くボタン。承認待ちがあれば、色と件数で知らせる。 */
@Composable
fun ApprovalButton(approval: ApprovalModel) {
    val p = LocalPalette.current
    val count = approval.pending.size + approval.extraWaiting
    val waiting = count > 0
    Box {
        BoxIconButton(if (waiting) Icons.Filled.GppMaybe else Icons.Outlined.VerifiedUser, stringResource(R.string.approvals_title), if (waiting) p.warn else p.accent) { approval.sheet = true }
        if (waiting) {
            Box(
                Modifier.align(Alignment.TopEnd).offset(x = (-1).dp, y = 1.dp).sizeIn(minWidth = 18.dp, minHeight = 18.dp).clip(CircleShape).background(p.danger).padding(horizontal = 4.dp),
                contentAlignment = Alignment.Center,
            ) {
                Text("$count", color = Color.White, fontSize = 10.sp, fontWeight = FontWeight.Bold)
            }
        }
    }
}
