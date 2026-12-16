package com.moontechnica.nohack

import androidx.activity.compose.BackHandler
import androidx.compose.foundation.background
import androidx.compose.foundation.border
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Box
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.Spacer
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
import androidx.compose.material.icons.outlined.Devices
import androidx.compose.material.icons.outlined.Fingerprint
import androidx.compose.material.icons.outlined.Laptop
import androidx.compose.material.icons.outlined.QrCodeScanner
import androidx.compose.material.icons.outlined.VerifiedUser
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
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.graphics.vector.ImageVector
import androidx.compose.ui.text.font.FontFamily
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.text.style.TextAlign
import androidx.compose.ui.text.style.TextOverflow
import androidx.compose.ui.unit.dp
import androidx.compose.ui.unit.sp
import uniffi.mobile_core.PendingApproval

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

    Column(Modifier.fillMaxSize().background(p.bg).safeDrawingPadding()) {
        TopBar("パソコンの承認", trailing = { LinkButton("閉じる", color = p.accent) { approval.sheet = false } })
        Column(
            Modifier.weight(1f).verticalScroll(rememberScrollState()).padding(horizontal = 20.dp).padding(top = 8.dp, bottom = 24.dp),
            verticalArrangement = Arrangement.spacedBy(16.dp),
        ) {
            when (val state = approval.state) {
                PairState.Unpaired -> {
                    Hero(Icons.Outlined.Devices, p.text, "パソコンの操作を、この端末で承認", "パソコンの NoHack でのブラウザ拡張への入力などを、指紋や顔で承認できます。")
                    PrimaryButton("パソコンの QR を読み取る", icon = Icons.Outlined.QrCodeScanner, enabled = !approval.busy && approval.available) { scanning = true }
                    if (approval.busy) Waiting("パソコンに接続しています")
                }
                is PairState.Pairing -> {
                    Card {
                        if (state.sas != null) {
                            Text("パソコンの画面の 6 桁と同じか確かめてください。同じなら、パソコンで「登録する」を押します。", color = p.muted, style = Type.sub, textAlign = TextAlign.Center)
                            Text(
                                state.sas,
                                Modifier.fillMaxWidth().clip(RoundedCornerShape(14.dp)).background(p.fill).padding(vertical = 18.dp),
                                color = p.text, fontSize = 42.sp, fontWeight = FontWeight.Bold, fontFamily = FontFamily.Monospace,
                                letterSpacing = 4.sp, textAlign = TextAlign.Center,
                            )
                        }
                        Waiting("パソコンでの確認を待っています")
                    }
                    LinkButton("やめる", Modifier.fillMaxWidth(), color = p.danger) { approval.unpair() }
                }
                PairState.Paired -> {
                    if (approval.pending.isEmpty()) {
                        Hero(Icons.Filled.VerifiedUser, p.accent, "承認待ちはありません", "パソコンで操作すると、ここに依頼が届きます。")
                    } else {
                        approval.pending.forEach { item -> Request(approval, item) }
                    }
                    Spacer(Modifier.size(4.dp))
                    Text("この端末は、パソコンの承認に使う端末として登録されています。", Modifier.fillMaxWidth(), color = p.muted, style = Type.foot, textAlign = TextAlign.Center)
                    LinkButton("ペアリングを解除", Modifier.fillMaxWidth(), color = p.danger) { confirmUnpair = true }
                }
            }
            approval.message?.let { Text(it, Modifier.fillMaxWidth(), color = p.muted, style = Type.foot, textAlign = TextAlign.Center) }
            SharedSections(shared)
        }
    }

    if (confirmUnpair) {
        Confirm("この端末のペアリングを解除しますか？", "パソコン側の登録は、パソコンの設定で失効してください。", "解除する", { confirmUnpair = false }) { approval.unpair() }
    }
}

/** 中央寄せの案内（未登録・空の状態）。 */
@Composable
private fun Hero(icon: ImageVector, tint: Color, title: String, text: String) {
    val p = LocalPalette.current
    Column(Modifier.fillMaxWidth().padding(vertical = 28.dp), horizontalAlignment = Alignment.CenterHorizontally) {
        IconBadge(icon, tint, 76.dp)
        Text(title, Modifier.padding(top = 18.dp), color = p.text, style = Type.heading, textAlign = TextAlign.Center)
        Text(text, Modifier.padding(top = 6.dp), color = p.muted, style = Type.sub, textAlign = TextAlign.Center)
    }
}

@Composable
private fun Card(content: @Composable () -> Unit) {
    val p = LocalPalette.current
    val shape = RoundedCornerShape(18.dp)
    Column(
        Modifier.fillMaxWidth().clip(shape).background(p.surface).border(1.dp, p.line, shape).padding(16.dp),
        verticalArrangement = Arrangement.spacedBy(16.dp), horizontalAlignment = Alignment.CenterHorizontally,
    ) { content() }
}

@Composable
private fun Waiting(text: String) {
    val p = LocalPalette.current
    Row(Modifier.fillMaxWidth(), horizontalArrangement = Arrangement.Center, verticalAlignment = Alignment.CenterVertically) {
        CircularProgressIndicator(Modifier.size(16.dp), color = p.muted, strokeWidth = 2.dp)
        Text(text, Modifier.padding(start = 8.dp), color = p.muted, style = Type.foot)
    }
}

/** 1 件の依頼。拒否と承認を、同じ幅で並べる。 */
@Composable
private fun Request(approval: ApprovalModel, item: PendingApproval) {
    val p = LocalPalette.current
    Card {
        Row(Modifier.fillMaxWidth(), horizontalArrangement = Arrangement.spacedBy(12.dp)) {
            Box(Modifier.size(40.dp).clip(RoundedCornerShape(11.dp)).background(p.accent.copy(alpha = 0.14f)), contentAlignment = Alignment.Center) {
                Icon(Icons.Outlined.Laptop, null, tint = p.accent, modifier = Modifier.size(22.dp))
            }
            Column(Modifier.weight(1f), verticalArrangement = Arrangement.spacedBy(3.dp)) {
                Text(item.summary, color = p.text, style = Type.heading)
                if (item.origin.isNotEmpty() && !item.summary.contains(item.origin)) {
                    Text(item.origin, color = p.muted, style = Type.foot, fontFamily = FontFamily.Monospace, maxLines = 2, overflow = TextOverflow.Ellipsis)
                }
            }
        }
        Row(horizontalArrangement = Arrangement.spacedBy(10.dp)) {
            SecondaryButton("拒否", Modifier.weight(1f), danger = true, enabled = !approval.busy) { approval.deny(item) }
            PrimaryButton("承認", Modifier.weight(1f), icon = Icons.Outlined.Fingerprint, enabled = !approval.busy) { approval.approve(item) }
        }
    }
}

/** 承認の画面を開くボタン。承認待ちがあれば、色と件数で知らせる。 */
@Composable
fun ApprovalButton(approval: ApprovalModel) {
    val p = LocalPalette.current
    val count = approval.pending.size + approval.extraWaiting
    val waiting = count > 0
    Box {
        BarButton(if (waiting) Icons.Filled.GppMaybe else Icons.Outlined.VerifiedUser, "パソコンの承認", if (waiting) p.warn else p.accent) { approval.sheet = true }
        if (waiting) {
            Box(
                Modifier.align(Alignment.TopEnd).offset(x = (-2).dp, y = 2.dp).sizeIn(minWidth = 17.dp, minHeight = 17.dp).clip(CircleShape).background(p.danger),
                contentAlignment = Alignment.Center,
            ) {
                Text("$count", color = Color.White, fontSize = 10.sp, fontWeight = FontWeight.Bold)
            }
        }
    }
}
