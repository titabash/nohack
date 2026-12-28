package com.moontechnica.nohack

import android.content.ClipboardManager
import android.content.Context
import android.content.Intent
import android.text.format.DateUtils
import androidx.activity.compose.BackHandler
import androidx.compose.foundation.Canvas
import androidx.compose.foundation.background
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.ColumnScope
import androidx.compose.foundation.layout.aspectRatio
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.safeDrawingPadding
import androidx.compose.foundation.layout.widthIn
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.foundation.verticalScroll
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.automirrored.outlined.ArrowBack
import androidx.compose.material.icons.outlined.Add
import androidx.compose.material.icons.outlined.CameraAlt
import androidx.compose.material.icons.outlined.ContentCopy
import androidx.compose.material.icons.outlined.ContentPaste
import androidx.compose.material.icons.outlined.Fingerprint
import androidx.compose.material.icons.outlined.Laptop
import androidx.compose.material.icons.outlined.Share
import androidx.compose.material3.AlertDialog
import androidx.compose.material3.Text
import androidx.compose.material3.TextButton
import androidx.compose.runtime.Composable
import androidx.compose.runtime.LaunchedEffect
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.setValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.draw.clip
import androidx.compose.ui.geometry.Offset
import androidx.compose.ui.geometry.Size
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.res.stringResource
import androidx.compose.ui.semantics.contentDescription
import androidx.compose.ui.semantics.semantics
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.unit.dp
import kotlinx.coroutines.delay
import uniffi.mobile_core.isSyncCode
import uniffi.mobile_core.qrModules
import kotlin.math.floor

/*
 * 端末間の同期（どの端末でも単独で開ける方式）の画面。
 * 新しい端末を加える（この端末のコードを見せる）・加わる（相手のコードを読む）・外す。
 */

@Composable
private fun SyncPage(title: String, back: () -> Unit, content: @Composable ColumnScope.() -> Unit) {
    BackHandler(onBack = back)
    Column(Modifier.fillMaxSize().background(LocalPalette.current.bg).topGlow(300.dp, 0.5f).safeDrawingPadding()) {
        TopBar(title, leading = { BarButton(Icons.AutoMirrored.Outlined.ArrowBack, stringResource(R.string.back), onClick = back) })
        Column(
            Modifier.weight(1f).verticalScroll(rememberScrollState()).padding(horizontal = 20.dp).padding(top = 8.dp, bottom = 88.dp),
            verticalArrangement = Arrangement.spacedBy(14.dp), content = content,
        )
    }
}

/** 相手に読み取ってもらう QR コード。升目はコア（Rust）が作る。 */
@Composable
private fun QrCode(text: String) {
    val qr = remember(text) { qrModules(text) } ?: return
    val label = stringResource(R.string.sync_qr_label)
    Column(Modifier.fillMaxWidth(), horizontalAlignment = Alignment.CenterHorizontally) {
        Canvas(Modifier.widthIn(max = 260.dp).fillMaxWidth().aspectRatio(1f).clip(RoundedCornerShape(14.dp)).background(Color.White).semantics { contentDescription = label }) {
            val count = qr.size.toInt()
            val step = floor(size.width / (count + 8))
            val inset = (size.width - step * count) / 2
            qr.dark.forEachIndexed { i, dark ->
                if (dark) drawRect(Color.Black, Offset(inset + (i % count) * step, inset + (i / count) * step), Size(step, step))
            }
        }
    }
}

@Composable
private fun Confirm(title: String, text: String, action: String, dismiss: () -> Unit, run: () -> Unit) {
    val p = LocalPalette.current
    AlertDialog(
        dismiss, containerColor = p.fill,
        title = { Text(title, color = p.text, style = Type.heading) },
        text = { Text(text, color = p.muted, style = Type.sub) },
        confirmButton = { TextButton({ dismiss(); run() }) { Text(action, color = p.danger) } },
        dismissButton = { TextButton(dismiss) { Text(stringResource(R.string.cancel), color = p.text) } },
    )
}

@Composable
private fun Heading(text: String) = Text(text, color = LocalPalette.current.text, style = Type.heading, fontWeight = FontWeight.Bold)

@Composable
private fun Note(text: String) = Text(text, color = LocalPalette.current.muted, style = Type.foot)

/** 同期の設定。右上のメニューから開く。 */
@Composable
fun DeviceSyncScreen(model: AppModel) {
    val sync = model.sync
    val code = model.inviteCode
    var removing by remember { mutableStateOf<String?>(null) }
    var resetting by remember { mutableStateOf(false) }
    var startingOver by remember { mutableStateOf(false) }
    LaunchedEffect(Unit) {
        while (true) {
            model.refreshSync()
            delay(700)
        }
    }
    val back = { if (code != null) model.cancelInvite() else model.syncOpen = false }
    SyncPage(stringResource(R.string.sync_title), back) {
        when {
            sync.state == "removed" -> {
                Notice(stringResource(R.string.sync_removed))
                SecondaryButton(stringResource(R.string.sync_start_over), danger = true, enabled = !model.busy) { startingOver = true }
            }
            sync.state == "forked" -> {
                Notice(stringResource(R.string.sync_forked))
                PrimaryButton(stringResource(R.string.sync_reset), enabled = !model.busy) { resetting = true }
                SecondaryButton(stringResource(R.string.sync_start_over), danger = true, enabled = !model.busy) { startingOver = true }
            }
            code != null -> Invite(model, code)
            else -> {
                if (sync.peers.isEmpty()) Note(stringResource(R.string.sync_only_here))
                sync.peers.forEach { peer ->
                    val at = peer.syncedAt?.let { DateUtils.getRelativeTimeSpanString(it.toLong() * 1000).toString() }
                    StatusRow(
                        Icons.Outlined.Laptop, peer.name,
                        if (at != null) stringResource(R.string.sync_last, at) else stringResource(R.string.sync_never),
                        trailing = { LinkButton(stringResource(R.string.sync_remove), color = LocalPalette.current.danger, enabled = !model.busy) { removing = peer.id } },
                    )
                }
                PrimaryButton(stringResource(R.string.sync_add), icon = Icons.Outlined.Add, enabled = !model.busy, loading = model.busy) { model.startInvite() }
                Note(stringResource(R.string.sync_note))
            }
        }
    }
    removing?.let { id ->
        Confirm(stringResource(R.string.sync_remove_title), stringResource(R.string.sync_remove_text), stringResource(R.string.sync_remove_action), { removing = null }) { model.removeDevice(id) }
    }
    if (resetting) Confirm(stringResource(R.string.sync_reset), stringResource(R.string.sync_reset_text), stringResource(R.string.sync_reset_action), { resetting = false }) { model.resetSync() }
    if (startingOver) Confirm(stringResource(R.string.sync_start_over), stringResource(R.string.sync_start_over_text), stringResource(R.string.sync_start_over_action), { startingOver = false }) { model.startOverSync() }
}

@Composable
private fun Invite(model: AppModel, code: String) {
    val context = LocalContext.current
    val view = model.sync.invite
    when (view?.state) {
        "check" -> {
            Heading(stringResource(R.string.sync_same_number, view.name))
            CodeBox(view.code, 40.dp)
            Note(stringResource(R.string.sync_give_note))
            PrimaryButton(stringResource(R.string.sync_give), icon = Icons.Outlined.Fingerprint, enabled = !model.busy, loading = model.busy) { model.confirmInvite(view.code) }
            SecondaryButton(stringResource(R.string.sync_different), danger = true, enabled = !model.busy) { model.cancelInvite() }
        }
        "confirmed" -> WaitingRow(stringResource(R.string.sync_wait_other))
        "joined" -> {
            Heading(stringResource(R.string.sync_joined, view.name))
            PrimaryButton(stringResource(R.string.sync_done)) { model.cancelInvite() }
        }
        else -> {
            QrCode(code)
            Bullet(stringResource(R.string.sync_step_open), "1")
            Bullet(stringResource(R.string.sync_step_scan), "2")
            val label = stringResource(R.string.sync_code)
            SecondaryButton(stringResource(R.string.sync_copy), icon = Icons.Outlined.ContentCopy) { model.copy(code, label, 120) }
            SecondaryButton(stringResource(R.string.sync_send), icon = Icons.Outlined.Share) {
                context.startActivity(Intent.createChooser(Intent(Intent.ACTION_SEND).setType("text/plain").putExtra(Intent.EXTRA_TEXT, code), null))
            }
            Note(stringResource(R.string.sync_code_note))
            WaitingRow(stringResource(R.string.sync_waiting))
        }
    }
}

/** 新しい端末の側: 使っている端末の QR を読み、番号を見比べて加わる。 */
@Composable
fun JoinScreen(model: AppModel) {
    val context = LocalContext.current
    var scanning by remember { mutableStateOf(false) }
    if (scanning) {
        QrScannerScreen(
            onScan = { scanning = false; model.startJoin(it) }, cancel = { scanning = false }, accepts = { isSyncCode(it) },
            hint = stringResource(R.string.sync_scan_hint), wrongHint = stringResource(R.string.sync_scan_wrong),
        )
        return
    }
    SyncPage(stringResource(R.string.sync_join_title), { if (!model.busy) model.cancelJoin(close = true) }) {
        val join = model.join
        if (join != null) {
            Heading(stringResource(R.string.sync_same_number, join.name))
            CodeBox(join.code, 40.dp)
            Note(stringResource(R.string.sync_join_note))
            if (model.busy) WaitingRow(stringResource(R.string.sync_wait_other))
            PrimaryButton(stringResource(R.string.sync_join_confirm), icon = Icons.Outlined.Fingerprint, enabled = !model.busy) { model.finishJoin() }
            SecondaryButton(stringResource(R.string.sync_different), danger = true, enabled = !model.busy) { model.cancelJoin(close = false) }
        } else {
            Note(stringResource(R.string.sync_join_text))
            Bullet(stringResource(R.string.sync_join_step_open), "1")
            Bullet(stringResource(R.string.sync_join_step_scan), "2")
            if (model.busy) WaitingRow(stringResource(R.string.sync_connecting))
            PrimaryButton(stringResource(R.string.scan_qr), icon = Icons.Outlined.CameraAlt, enabled = !model.busy) { scanning = true }
            SecondaryButton(stringResource(R.string.sync_paste), icon = Icons.Outlined.ContentPaste, enabled = !model.busy) {
                val clip = (context.getSystemService(Context.CLIPBOARD_SERVICE) as ClipboardManager).primaryClip
                model.startJoin(clip?.takeIf { it.itemCount > 0 }?.getItemAt(0)?.coerceToText(context)?.toString().orEmpty())
            }
        }
    }
}
