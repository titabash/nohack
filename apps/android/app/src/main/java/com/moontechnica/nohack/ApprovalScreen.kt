package com.moontechnica.nohack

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
import androidx.compose.ui.semantics.contentDescription
import androidx.compose.ui.semantics.heading
import androidx.compose.ui.semantics.semantics
import androidx.compose.ui.text.SpanStyle
import androidx.compose.ui.text.buildAnnotatedString
import androidx.compose.ui.text.font.FontFamily
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.text.style.TextAlign
import androidx.compose.ui.text.style.TextOverflow
import androidx.compose.ui.text.withStyle
import androidx.compose.ui.unit.dp
import androidx.compose.ui.unit.sp
import kotlinx.coroutines.delay
import uniffi.mobile_core.PendingApproval

/**
 * 承認を待つ 1 件の見せ方。パソコンの依頼（PendingApproval）と、鍵を分けて持つ側の依頼（DecryptRequest）を同じ形で出す。
 * `site` は見出しに入れるサイト名、`action` はその後ろに続く一言。
 */
class RequestUi(
    val key: String,
    val agent: Boolean,
    val site: String?,
    val particle: String,
    val action: String,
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
                onScan = { approval.pair(it); scanning = false },
                cancel = { scanning = false },
                accepts = { it.trim().startsWith("nhq1-") },
                title = "パソコンの QR を読み取る",
                hint = "パソコンの NoHack「設定 → スマートフォンによる承認」の QR を枠に入れてください",
                wrongHint = "これは NoHack のペアリングの QR ではありません",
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

    Column(Modifier.fillMaxSize().background(p.bg).topGlow(if (focus != null) 560.dp else 360.dp, if (focus != null) 1f else 0.6f).safeDrawingPadding()) {
        TopBar("パソコンの承認", trailing = { LinkButton("閉じる", color = p.accent) { approval.sheet = false } })
        Column(
            Modifier.weight(1f).verticalScroll(rememberScrollState()).padding(horizontal = 20.dp).padding(top = 4.dp, bottom = 28.dp),
            verticalArrangement = Arrangement.spacedBy(16.dp),
        ) {
            if (focus != null) {
                RequestHero(focus)
            } else if (waiting > 0) {
                SectionLabel("承認待ち　$waiting")
                SharedProposal(shared)
                requests.forEach { RequestCard(it) }
            }
            when (val state = approval.state) {
                PairState.Unpaired -> {
                    if (waiting == 0) {
                        Hero(Icons.Outlined.Devices, "パソコンの操作を\nこの端末で承認", "ログインなどを、指紋や顔で承認できます。")
                    }
                    CardBox {
                        Column(verticalArrangement = Arrangement.spacedBy(10.dp)) {
                            Bullet("パソコンの NoHack で「設定 → スマートフォンによる承認」を開く", "1")
                            Bullet("表示された QR を、この端末で読み取る", "2")
                            Bullet("両方の画面で、同じ 6 桁の番号を確かめる", "3")
                        }
                        PrimaryButton(
                            if (approval.busy) "パソコンに接続しています…" else "パソコンの QR を読み取る",
                            icon = Icons.Outlined.QrCodeScanner, enabled = !approval.busy && approval.available, loading = approval.busy,
                        ) { scanning = true }
                    }
                }
                is PairState.Pairing -> {
                    CardBox(align = Alignment.CenterHorizontally) {
                        if (state.sas != null) {
                            Text("番号を確かめてください", color = p.text, style = Type.heading, fontWeight = FontWeight.Bold, textAlign = TextAlign.Center)
                            CodeBox(state.sas, 40.dp, Modifier.semantics { contentDescription = state.sas.toList().joinToString(" ") }, spacing = 4.dp)
                            Text("パソコンと同じ番号なら、パソコンで「登録する」を押します。", color = p.muted, style = Type.sub, textAlign = TextAlign.Center)
                        }
                        WaitingRow("パソコンでの確認を待っています")
                    }
                    LinkButton("やめる", Modifier.fillMaxWidth(), color = p.danger) { approval.unpair() }
                }
                PairState.Paired -> if (waiting == 0) {
                    Hero(Icons.Filled.VerifiedUser, "承認待ちはありません", "パソコンで操作すると、ここに届きます。")
                }
            }
            approval.message?.let { Notice(it) }

            val paired = approval.state == PairState.Paired
            if (paired || shared.stage == SharedStage.Ready) SectionLabel("この端末の役割", Modifier.padding(top = 8.dp))
            if (paired) {
                StatusRow(Icons.Outlined.Laptop, "パソコンの操作を承認", "パソコンに登録されています。") {
                    LinkButton("解除", color = p.danger) { confirmUnpair = true }
                }
            }
            SharedStatus(shared)
        }
        // 主役の依頼は、残り時間とボタンを下に固定する。
        if (focus != null) {
            Column(Modifier.padding(horizontal = 20.dp).padding(top = 10.dp, bottom = 14.dp), verticalArrangement = Arrangement.spacedBy(12.dp)) {
                focus.secondsLeft?.let { Countdown(it) }
                DecisionButtons("承認", enabled = focus.enabled, onDeny = focus.deny, onApprove = focus.approve)
            }
        }
    }

    if (confirmUnpair) {
        Confirm("この端末のペアリングを解除しますか？", "パソコン側の登録は、パソコンの設定で失効してください。", "解除する", { confirmUnpair = false }) { approval.unpair() }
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
            "頼んだ覚えがなければ、拒否してください。", Modifier.padding(top = 8.dp, start = 8.dp, end = 8.dp),
            color = p.muted, fontSize = 14.5.sp, lineHeight = 23.sp, fontWeight = FontWeight.Medium, textAlign = TextAlign.Center,
        )
        RequestRows(ui, Modifier.padding(top = 24.dp))
    }
}

/** 何件も届いているときの、1 件ぶんのカード。 */
@Composable
private fun RequestCard(ui: RequestUi) {
    CardBox(spacing = 0.dp, padding = 0.dp) {
        Column(Modifier.padding(start = 16.dp, end = 16.dp, top = 16.dp, bottom = 6.dp), verticalArrangement = Arrangement.spacedBy(10.dp)) {
            SourceTag(ui.agent)
            Headline(ui, big = false)
        }
        ui.rows(this)
        Column(Modifier.padding(start = 16.dp, end = 16.dp, top = 4.dp, bottom = 16.dp), verticalArrangement = Arrangement.spacedBy(12.dp)) {
            ui.extra?.invoke(this)
            ui.secondsLeft?.let { Countdown(it) }
            DecisionButtons("承認", enabled = ui.enabled, onDeny = ui.deny, onApprove = ui.approve)
        }
    }
}

/** 見出し。サイト名を明るく入れる（「github.com に / ログインしようとしています」）。 */
@Composable
private fun Headline(ui: RequestUi, modifier: Modifier = Modifier, big: Boolean) {
    val p = LocalPalette.current
    val text = buildAnnotatedString {
        if (ui.site != null) {
            withStyle(SpanStyle(color = p.text)) { append(ui.site) }
            append(" ${ui.particle}\n")
        }
        append(ui.action)
    }
    Text(
        text, modifier.fillMaxWidth().semantics { heading() }, color = p.text,
        fontSize = if (big) 25.sp else 19.sp, lineHeight = if (big) 34.sp else 26.sp, fontWeight = FontWeight.Bold,
        textAlign = if (big) TextAlign.Center else TextAlign.Start,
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

/** 残り時間。最後の 10 秒は赤にする。 */
@Composable
fun Countdown(left: Int) {
    val p = LocalPalette.current
    val color = if (left <= 10) p.danger else p.faint
    Row(Modifier.fillMaxWidth(), horizontalArrangement = Arrangement.Center, verticalAlignment = Alignment.CenterVertically) {
        Icon(Icons.Outlined.Schedule, null, tint = color, modifier = Modifier.size(15.dp))
        Text("あと $left 秒で自動的に拒否", Modifier.padding(start = 6.dp), color = color, style = Type.foot, fontWeight = FontWeight.Medium)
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
    if (agent) Tag(Icons.Outlined.SmartToy, "AI エージェントからの依頼", p.accent, modifier)
    else Tag(Icons.Outlined.Laptop, "パソコンからの依頼", p.accent, modifier)
}

/** 行: サイト。https でないときは、鍵の代わりに警告の箱と一言を出す。 */
@Composable
fun SiteFact(origin: String) {
    val p = LocalPalette.current
    val secure = origin.trim().lowercase().startsWith("https://")
    FactRow(
        "サイト",
        icon = { if (secure) FactIcon(Icons.Outlined.Lock) else FactIcon(Icons.Outlined.WarningAmber, p.warn, p.warn.copy(alpha = 0.12f)) },
    ) {
        DomainText(origin)
        if (!secure) Text("通信が暗号化されていません", color = p.warn, style = Type.foot, fontWeight = FontWeight.Medium)
    }
}

/** 行: 依頼元。 */
@Composable
fun SourceFact(agent: Boolean, name: String, note: String) {
    val p = LocalPalette.current
    FactRow("依頼元", icon = { FactIcon(if (agent) Icons.Outlined.SmartToy else Icons.Outlined.Laptop, Color(0xFFB8C4C8), p.surface3) }) {
        Text(name, color = p.text, fontSize = 15.5.sp, lineHeight = 21.sp, fontWeight = FontWeight.SemiBold, maxLines = 2, overflow = TextOverflow.Ellipsis)
        Text(note, color = p.muted, style = Type.foot)
    }
}

/** 拒否と承認。拒否 : 承認 = 1 : 1.6 で並べ、押したときに小さな手応えを返す。 */
@Composable
fun DecisionButtons(approveText: String, enabled: Boolean, biometric: Boolean = true, onDeny: () -> Unit, onApprove: () -> Unit) {
    val haptics = rememberHaptics()
    Row(Modifier.fillMaxWidth(), horizontalArrangement = Arrangement.spacedBy(10.dp)) {
        SecondaryButton("拒否", Modifier.weight(1f), enabled = enabled) { haptics.reject(); onDeny() }
        PrimaryButton(approveText, Modifier.weight(1.6f), icon = if (biometric) Icons.Outlined.Fingerprint else null, enabled = enabled) { haptics.tick(); onApprove() }
    }
}

internal fun displayHost(origin: String): String = runCatching { java.net.URI(origin.trim()).host }.getOrNull() ?: origin.trim()

/** 依頼の種類の一言。くわしい内容は、パソコンが付けた説明をそのまま下に出す。 */
private fun operationTitle(item: PendingApproval): String = when {
    item.kind == "admin" -> "設定を変更しようとしています"
    item.op == "fill" || item.op == "agent_fill" -> "ログインしようとしています"
    item.op == "passkey_create" -> "パスキーを作ろうとしています"
    item.op == "passkey_get" -> "パスキーでログインしようとしています"
    else -> "操作の承認を求めています"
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
    val agent = item.op == "agent_fill" || item.summary.startsWith("AI エージェント")
    val host = remember(item.origin) { displayHost(item.origin) }
    val left = if (item.expiresAtMs > 0u) secondsUntil(item.expiresAtMs) else null
    val p = LocalPalette.current
    return RequestUi(
        key = item.requestId, agent = agent,
        site = host.takeIf { it.isNotEmpty() && item.kind != "admin" },
        particle = if (item.op == "passkey_create") "で" else "に",
        action = operationTitle(item), secondsLeft = left, enabled = !approval.busy,
        deny = { approval.deny(item) }, approve = { approval.approve(item) },
        rows = {
            if (item.origin.isNotEmpty()) {
                SiteFact(item.origin)
                CardLine()
            }
            // パソコンが付けた説明（署名に含まれる）。省かずに、そのまま出す。
            FactRow("内容", icon = { FactIcon(Icons.Outlined.Description, Color(0xFFB8C4C8), p.surface3) }) {
                Text(item.summary, color = p.text, style = Type.sub, fontWeight = FontWeight.Medium)
            }
            CardLine()
            SourceFact(agent, if (agent) "AI エージェント" else "パソコン", "パソコンの NoHack から")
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
        BoxIconButton(if (waiting) Icons.Filled.GppMaybe else Icons.Outlined.VerifiedUser, "パソコンの承認", if (waiting) p.warn else p.accent) { approval.sheet = true }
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
