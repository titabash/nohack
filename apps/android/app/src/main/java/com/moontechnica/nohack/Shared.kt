package com.moontechnica.nohack

import android.app.Application
import android.content.ClipData
import android.content.ClipboardManager
import android.graphics.Bitmap
import androidx.compose.foundation.Image
import androidx.compose.foundation.background
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.size
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.outlined.Check
import androidx.compose.material.icons.outlined.ContentCopy
import androidx.compose.material.icons.outlined.Fingerprint
import androidx.compose.material.icons.outlined.Key
import androidx.compose.material.icons.outlined.Laptop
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
import androidx.compose.ui.graphics.FilterQuality
import androidx.compose.ui.graphics.asImageBitmap
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.res.pluralStringResource
import androidx.compose.ui.res.stringResource
import androidx.compose.ui.text.font.FontFamily
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.text.style.TextAlign
import androidx.compose.ui.text.style.TextOverflow
import androidx.compose.ui.unit.dp
import androidx.compose.ui.unit.sp
import androidx.lifecycle.AndroidViewModel
import androidx.lifecycle.viewModelScope
import com.google.zxing.BarcodeFormat
import com.google.zxing.qrcode.QRCodeWriter
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.Job
import kotlinx.coroutines.delay
import kotlinx.coroutines.isActive
import kotlinx.coroutines.launch
import kotlinx.coroutines.withContext
import uniffi.mobile_core.siteName
import uniffi.mobile_core.DecryptRequest
import uniffi.mobile_core.MobileException
import uniffi.mobile_core.SharedDevice
import uniffi.mobile_core.brandIcon
import java.io.File

sealed interface SharedStage {
    data object Off : SharedStage
    /** パソコンにコードを渡して、構成の提案を待っている。 */
    data class Code(val code: String) : SharedStage
    /** パソコンから構成が届いた。確認コードを見比べる。 */
    data class Proposal(val fingerprint: String, val devices: UInt) : SharedStage
    /** 承認済み。パソコンが鍵を作るのを待っている。 */
    data object WaitingKeys : SharedStage
    data object Ready : SharedStage
}

/**
 * この端末を、パソコンと鍵を分けて持つ「確認する端末」として使う。
 * 鍵の持ち分は本人確認つきの鍵で封印してあり、依頼を認めるたびに指紋や顔を求める（Rust 側）。
 */
class SharedModel(app: Application) : AndroidViewModel(app) {
    var stage by mutableStateOf<SharedStage>(SharedStage.Off)
        private set
    var requests by mutableStateOf(listOf<DecryptRequest>())
        private set
    var unlocked by mutableStateOf(false)
        private set
    var itemCount by mutableStateOf(0)
        private set
    var message by mutableStateOf<String?>(null)
        private set
    var busy by mutableStateOf(false)
        private set

    private val device: SharedDevice? = try { SharedDevice(File(dataDir(app), "shared").path) } catch (e: Exception) { null }
    private var poller: Job? = null
    /** 検証用: 中継を使わず、同じネットワークの中だけでつなぐ。 */
    var directOnly = false

    val available: Boolean get() = device != null
    private var previewing = false

    /** 検証用: 見本の状態を出す。パソコンとは通信しない（確認用のビルドだけ）。 */
    fun preview(next: SharedStage, items: List<DecryptRequest> = emptyList(), open: Boolean = false, count: Int = 0) {
        if (!BuildConfig.DEBUG) return
        previewing = true
        poller?.cancel()
        poller = null
        stage = next
        requests = items
        unlocked = open
        itemCount = count
    }

    private fun text(e: Exception): String? = when (e) {
        is MobileException.Cancelled -> null
        is MobileException.Locked -> getApplication<Application>().getString(R.string.error_unlock_first)
        is MobileException.Failed -> e.detail
        else -> getApplication<Application>().getString(R.string.error_failed)
    }

    private fun run(work: (SharedDevice) -> Unit) {
        val d = device ?: return
        if (busy) return
        busy = true
        viewModelScope.launch {
            try {
                withContext(Dispatchers.IO) { work(d) }
                message = null
            } catch (e: Exception) {
                message = text(e)
            } finally {
                busy = false
            }
            refresh()
        }
    }

    /** 前面にいる間だけ、依頼を受け取れる（アプリを閉じている間の通知は未対応）。 */
    fun start() {
        val d = device ?: return
        if (poller != null || previewing) return
        poller = viewModelScope.launch {
            withContext(Dispatchers.IO) { if (d.exists()) runCatching { d.start(directOnly) } }
            while (isActive) {
                refresh()
                delay(1000)
            }
        }
    }

    fun stop() {
        poller?.cancel()
        poller = null
        lock()
    }

    private suspend fun refresh() {
        val d = device ?: return
        if (previewing) return
        withContext(Dispatchers.IO) {
            val status = d.status()
            if (!status.started) return@withContext Snapshot(SharedStage.Off, emptyList(), false, 0)
            runCatching { d.tick() }
            val proposal = d.proposal()
            val next = when {
                status.ready -> SharedStage.Ready
                proposal != null -> SharedStage.Proposal(proposal.fingerprint, proposal.devices)
                status.approved -> SharedStage.WaitingKeys
                else -> SharedStage.Code(runCatching { d.pairingCode() }.getOrDefault(""))
            }
            Snapshot(next, d.pending(), status.unlocked, runCatching { d.list().size }.getOrDefault(0))
        }.let {
            // 検証用: エミュレーターの画面からコードを写せないので、ログに出す（コードに秘密は含まれない）。
            if (BuildConfig.DEBUG && it.stage is SharedStage.Code && stage !is SharedStage.Code) android.util.Log.d("NoHackShared", "code ${it.stage.code}")
            stage = it.stage
            requests = it.requests
            unlocked = it.unlocked
            itemCount = it.items
        }
    }

    private class Snapshot(val stage: SharedStage, val requests: List<DecryptRequest>, val unlocked: Boolean, val items: Int)

    fun begin() = run { it.start(directOnly) }
    fun accept() = run { it.acceptProposal() }
    fun reject() = run { it.rejectProposal() }
    fun unlock() = run { it.unlock() }
    fun lock() {
        device?.lock()
        unlocked = false
    }

    fun approve(request: DecryptRequest) = run { it.approve(request.id) }
    fun deny(request: DecryptRequest) = run { it.deny(request.id) }
}

private fun qrBitmap(text: String): Bitmap? = runCatching {
    val matrix = QRCodeWriter().encode(text, BarcodeFormat.QR_CODE, 0, 0)
    val bitmap = Bitmap.createBitmap(matrix.width, matrix.height, Bitmap.Config.ARGB_8888)
    for (x in 0 until matrix.width) for (y in 0 until matrix.height) {
        bitmap.setPixel(x, y, if (matrix[x, y]) android.graphics.Color.BLACK else android.graphics.Color.WHITE)
    }
    bitmap
}.getOrNull()

private val agentKinds = setOf("agent_fill", "passkey_get", "passkey_create")

/** パソコンからの構成の提案。返事を待つものとして、承認の画面のいちばん上に出す。 */
@Composable
fun SharedProposal(shared: SharedModel) {
    val p = LocalPalette.current
    (shared.stage as? SharedStage.Proposal)?.let { stage ->
        CardBox {
            Column(verticalArrangement = Arrangement.spacedBy(10.dp)) {
                Tag(Icons.Outlined.Laptop, stringResource(R.string.proposal_tag), p.accent)
                Text(stringResource(R.string.proposal_title), color = p.text, fontSize = 19.sp, lineHeight = 26.sp, fontWeight = FontWeight.Bold)
            }
            Text(stringResource(R.string.proposal_text), color = p.muted, style = Type.sub)
            // 4 文字ずつ 5 組（24 文字）。狭い画面でも 1 行に収まる大きさにする。
            CodeBox(stage.fingerprint, 15.dp)
            Text(pluralStringResource(R.plurals.proposal_devices, stage.devices.toInt(), stage.devices.toInt()), color = p.muted, style = Type.foot)
            DecisionButtons(stringResource(R.string.approve), enabled = !shared.busy, biometric = false, onDeny = { shared.reject() }) { shared.accept() }
        }
    }
}

/** 項目を開く依頼 1 件。サイト・項目・依頼元を行に分けて見せる。 */
@Composable
fun sharedRequestUi(shared: SharedModel, request: DecryptRequest): RequestUi {
    val p = LocalPalette.current
    // 見出しは登録ドメインだけ（全体はカードの「サイト」に出す）。
    val site = remember(request.origin) { siteName(request.origin) }
    val agent = request.kind in agentKinds || request.agent.isNotEmpty()
    val known = request.kind in agentKinds && site.isNotEmpty()
    return RequestUi(
        key = request.id, agent = agent,
        headline = requestHeadline(if (request.kind in agentKinds) request.kind else "open", site.takeIf { known }),
        purpose = if (agent) request.purpose.trim() else "",
        secondsLeft = request.secondsLeft.toInt(), enabled = !shared.busy,
        deny = { shared.deny(request) }, approve = { shared.approve(request) },
        rows = {
            if (request.origin.isNotEmpty()) {
                SiteFact(request.origin)
                CardLine()
            }
            // どの項目か。
            FactRow(stringResource(R.string.fact_item), icon = { ItemMark(request.title.ifEmpty { "?" }, remember(request.origin) { brandIcon(request.origin) }, size = 30.dp) }) {
                Text(
                    request.title.ifEmpty { stringResource(R.string.shown_after_unlock) }, color = if (request.title.isEmpty()) p.muted else p.text,
                    fontSize = 15.5.sp, lineHeight = 21.sp, fontWeight = FontWeight.SemiBold, maxLines = 2, overflow = TextOverflow.Ellipsis,
                )
                if (request.username.isNotEmpty()) Text(request.username, color = p.muted, style = Type.foot, maxLines = 1, overflow = TextOverflow.Ellipsis)
            }
            if (request.agent.isNotEmpty()) {
                CardLine()
                SourceFact(true, request.agent, stringResource(R.string.agent_name_note))
            }
        },
        extra = {
            if (request.title.isEmpty() && !shared.unlocked) {
                SecondaryButton(stringResource(R.string.unlock_to_see_item), Modifier.fillMaxWidth(), icon = Icons.Outlined.Fingerprint, enabled = !shared.busy) { shared.unlock() }
            }
            Text(
                stringResource(if (request.agent.isNotEmpty() || request.origin.isNotEmpty()) R.string.shared_note_reported else R.string.shared_note),
                Modifier.fillMaxWidth().padding(horizontal = 4.dp), color = p.faint, style = Type.foot, textAlign = TextAlign.Center,
            )
        },
    )
}

/** 承認の画面の中の、「パソコンと鍵を分けて持つ」の準備と状態。 */
@Composable
fun SharedStatus(shared: SharedModel) {
    val p = LocalPalette.current
    val context = LocalContext.current
    val haptics = rememberHaptics()
    var copied by remember { mutableStateOf(false) }

    when (val stage = shared.stage) {
        SharedStage.Off -> CardBox {
            Text(stringResource(R.string.split_title), color = p.text, style = Type.heading)
            Column(verticalArrangement = Arrangement.spacedBy(8.dp)) {
                Bullet(stringResource(R.string.split_bullet1))
                Bullet(stringResource(R.string.split_bullet2))
            }
            SecondaryButton(stringResource(R.string.make_code), Modifier.fillMaxWidth(), enabled = !shared.busy && shared.available) { shared.begin() }
        }
        is SharedStage.Code -> CardBox(align = Alignment.CenterHorizontally) {
            Text(stringResource(R.string.split_title), Modifier.fillMaxWidth(), color = p.text, style = Type.heading)
            Column(Modifier.fillMaxWidth(), verticalArrangement = Arrangement.spacedBy(10.dp)) {
                Bullet(stringResource(R.string.split_step1), "1")
                Bullet(stringResource(R.string.split_step2), "2")
            }
            val bitmap = remember(stage.code) { qrBitmap(stage.code) }
            if (bitmap != null) {
                Image(
                    bitmap.asImageBitmap(), stringResource(R.string.code_qr_desc),
                    Modifier.size(200.dp).clip(RoundedCornerShape(14.dp)).background(Color.White).padding(8.dp),
                    filterQuality = FilterQuality.None,
                )
            }
            SecondaryButton(stringResource(if (copied) R.string.copied else R.string.copy_code), Modifier.fillMaxWidth(), icon = if (copied) Icons.Outlined.Check else Icons.Outlined.ContentCopy) {
                context.getSystemService(ClipboardManager::class.java)?.setPrimaryClip(ClipData.newPlainText("NoHack", stage.code))
                haptics.confirm()
                copied = true
            }
            WaitingRow(stringResource(R.string.waiting_proposal))
            Text(stringResource(R.string.code_no_secret), color = p.muted, style = Type.foot)
        }
        // 提案は、返事を待つものとして上に出す（SharedRequests）。
        is SharedStage.Proposal -> Unit
        SharedStage.WaitingKeys -> CardBox(align = Alignment.CenterHorizontally) {
            Text(stringResource(R.string.approved_here), color = p.text, style = Type.heading, textAlign = TextAlign.Center)
            WaitingRow(stringResource(R.string.continue_on_pc))
        }
        SharedStage.Ready -> StatusRow(
            Icons.Outlined.Key, stringResource(R.string.split_ready_title),
            if (shared.unlocked) pluralStringResource(R.plurals.shared_items, shared.itemCount, shared.itemCount) else stringResource(R.string.requests_show_above),
            footer = stringResource(R.string.only_while_open),
        )
    }
    shared.message?.let { Notice(it) }
}
