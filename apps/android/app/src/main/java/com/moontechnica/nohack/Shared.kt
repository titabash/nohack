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
import uniffi.mobile_core.DecryptRequest
import uniffi.mobile_core.MobileException
import uniffi.mobile_core.SharedDevice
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
        is MobileException.Locked -> "ロックを解除してください。"
        is MobileException.Failed -> e.detail
        else -> "操作に失敗しました。"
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
                Tag(Icons.Outlined.Laptop, "パソコンからの提案", p.accent)
                Text("鍵を分けて持つ構成の確認", color = p.text, fontSize = 19.sp, lineHeight = 26.sp, fontWeight = FontWeight.Bold)
            }
            Text("パソコンの確認コードと見比べてください。", color = p.muted, style = Type.sub)
            CodeBox(stage.fingerprint, 24.dp)
            Text("${stage.devices} 台の端末で鍵を分けます。コードが同じときだけ承認してください。", color = p.muted, style = Type.foot)
            DecisionButtons("承認", enabled = !shared.busy, biometric = false, onDeny = { shared.reject() }) { shared.accept() }
        }
    }
}

/** 項目を開く依頼 1 件。サイト・項目・依頼元を行に分けて見せる。 */
@Composable
fun sharedRequestUi(shared: SharedModel, request: DecryptRequest): RequestUi {
    val p = LocalPalette.current
    val site = displayHost(request.origin)
    val (particle, action) = when (request.kind) {
        "agent_fill" -> "に" to "ログインしようとしています"
        "passkey_get" -> "に" to "パスキーでログインしようとしています"
        "passkey_create" -> "で" to "パスキーを作ろうとしています"
        else -> "" to "この項目をパソコンで\n開こうとしています"
    }
    val known = request.kind in agentKinds && site.isNotEmpty()
    return RequestUi(
        key = request.id, agent = request.kind in agentKinds, site = site.takeIf { known }, particle = particle, action = action,
        secondsLeft = request.secondsLeft.toInt(), enabled = !shared.busy,
        deny = { shared.deny(request) }, approve = { shared.approve(request) },
        rows = {
            if (request.origin.isNotEmpty()) {
                SiteFact(request.origin)
                CardLine()
            }
            // どの項目か。
            FactRow("項目", icon = { LetterAvatar(request.title.ifEmpty { "?" }, 30.dp) }) {
                Text(
                    request.title.ifEmpty { "ロック解除後に表示" }, color = if (request.title.isEmpty()) p.muted else p.text,
                    fontSize = 15.5.sp, lineHeight = 21.sp, fontWeight = FontWeight.SemiBold, maxLines = 2, overflow = TextOverflow.Ellipsis,
                )
                if (request.username.isNotEmpty()) Text(request.username, color = p.muted, style = Type.foot, maxLines = 2, overflow = TextOverflow.Ellipsis)
            }
            if (request.agent.isNotEmpty()) {
                CardLine()
                SourceFact(true, request.agent, "AI が名乗った名前")
            }
        },
        extra = {
            if (request.title.isEmpty() && !shared.unlocked) {
                SecondaryButton("ロックを解除して項目名を見る", Modifier.fillMaxWidth(), icon = Icons.Outlined.Fingerprint, enabled = !shared.busy) { shared.unlock() }
            }
            Text(
                if (request.agent.isNotEmpty() || request.origin.isNotEmpty()) "サイトと依頼元はパソコンの申告です。承認すると、この項目だけがパソコンで開きます。"
                else "承認すると、この項目だけがパソコンで開きます。",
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
            Text("パソコンと鍵を分けて持つ", color = p.text, style = Type.heading)
            Column(verticalArrangement = Arrangement.spacedBy(8.dp)) {
                Bullet("パスワードは、パソコンとこの端末がそろったときだけ開きます。")
                Bullet("パソコンの前にいなくても、AI エージェントのログインをこの端末で許可できます。")
            }
            SecondaryButton("この端末のコードを作る", Modifier.fillMaxWidth(), enabled = !shared.busy && shared.available) { shared.begin() }
        }
        is SharedStage.Code -> CardBox(align = Alignment.CenterHorizontally) {
            Text("パソコンと鍵を分けて持つ", Modifier.fillMaxWidth(), color = p.text, style = Type.heading)
            Column(Modifier.fillMaxWidth(), verticalArrangement = Arrangement.spacedBy(10.dp)) {
                Bullet("パソコンの NoHack で「スマートフォンの確認で使う」を選ぶ", "1")
                Bullet("この端末のコードを入力する", "2")
            }
            val bitmap = remember(stage.code) { qrBitmap(stage.code) }
            if (bitmap != null) {
                Image(
                    bitmap.asImageBitmap(), "この端末のコードの QR",
                    Modifier.size(200.dp).clip(RoundedCornerShape(14.dp)).background(Color.White).padding(8.dp),
                    filterQuality = FilterQuality.None,
                )
            }
            SecondaryButton(if (copied) "コピーしました" else "コードをコピー", Modifier.fillMaxWidth(), icon = if (copied) Icons.Outlined.Check else Icons.Outlined.ContentCopy) {
                context.getSystemService(ClipboardManager::class.java)?.setPrimaryClip(ClipData.newPlainText("NoHack", stage.code))
                haptics.confirm()
                copied = true
            }
            WaitingRow("パソコンからの提案を待っています")
            Text("コードに秘密は含まれません。", color = p.muted, style = Type.foot)
        }
        // 提案は、返事を待つものとして上に出す（SharedRequests）。
        is SharedStage.Proposal -> Unit
        SharedStage.WaitingKeys -> CardBox(align = Alignment.CenterHorizontally) {
            Text("この端末での承認は済みました", color = p.text, style = Type.heading, textAlign = TextAlign.Center)
            WaitingRow("パソコンで鍵の作成を進めてください")
        }
        SharedStage.Ready -> StatusRow(
            Icons.Outlined.Key, "パソコンと鍵を分けて持つ端末",
            if (shared.unlocked) "共有している項目: ${shared.itemCount} 件" else "依頼が届くと、上に表示されます。",
            footer = "依頼を受け取れるのは、このアプリを開いている間だけです。",
        )
    }
    shared.message?.let { Notice(it) }
}
