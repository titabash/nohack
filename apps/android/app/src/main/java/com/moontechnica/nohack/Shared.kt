package com.moontechnica.nohack

import android.app.Application
import android.content.ClipData
import android.content.ClipboardManager
import android.graphics.Bitmap
import androidx.compose.foundation.Image
import androidx.compose.foundation.background
import androidx.compose.foundation.border
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.size
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.outlined.ContentCopy
import androidx.compose.material.icons.outlined.Fingerprint
import androidx.compose.material.icons.outlined.Key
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
        if (poller != null) return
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

@Composable
private fun Panel(content: @Composable () -> Unit) {
    val p = LocalPalette.current
    val shape = RoundedCornerShape(18.dp)
    Column(
        Modifier.fillMaxWidth().clip(shape).background(p.surface).border(1.dp, p.line, shape).padding(16.dp),
        verticalArrangement = Arrangement.spacedBy(14.dp), horizontalAlignment = Alignment.CenterHorizontally,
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

private fun headline(request: DecryptRequest): String {
    val site = runCatching { java.net.URI(request.origin).host }.getOrNull() ?: request.origin
    return when (request.kind) {
        "agent_fill" -> "AI エージェントが $site へのログインを求めています"
        "passkey_get" -> "AI エージェントが $site へのパスキーでのログインを求めています"
        "passkey_create" -> "AI エージェントが $site にパスキーを作ろうとしています"
        else -> "パソコンがこの項目を開こうとしています"
    }
}

/** 承認の画面の中の、「パソコンと鍵を分けて持つ」の部分。 */
@Composable
fun SharedSections(shared: SharedModel) {
    val p = LocalPalette.current
    val context = LocalContext.current
    var copied by remember { mutableStateOf(false) }

    when (val stage = shared.stage) {
        SharedStage.Off -> Panel {
            Text("パソコンと鍵を分けて持つ", Modifier.fillMaxWidth(), color = p.text, style = Type.heading)
            Text(
                "パスワードは、パソコンとこの端末の両方がそろったときだけ開きます。パソコンの前にいなくても、AI エージェントのログインをこの端末の指紋や顔で許可できます。",
                Modifier.fillMaxWidth(), color = p.muted, style = Type.sub,
            )
            SecondaryButton("この端末のコードを作る", Modifier.fillMaxWidth(), enabled = !shared.busy && shared.available) { shared.begin() }
        }
        is SharedStage.Code -> Panel {
            Text("パソコンと鍵を分けて持つ", Modifier.fillMaxWidth(), color = p.text, style = Type.heading)
            Text("パソコンの NoHack で「スマートフォンの確認で使う」を選び、このコードを入力してください。", color = p.muted, style = Type.sub, textAlign = TextAlign.Center)
            val bitmap = remember(stage.code) { qrBitmap(stage.code) }
            if (bitmap != null) {
                Image(
                    bitmap.asImageBitmap(), "この端末のコードの QR",
                    Modifier.size(200.dp).clip(RoundedCornerShape(14.dp)).background(Color.White).padding(6.dp),
                    filterQuality = FilterQuality.None,
                )
            }
            SecondaryButton(if (copied) "コピーしました" else "コードをコピー", Modifier.fillMaxWidth(), icon = Icons.Outlined.ContentCopy) {
                context.getSystemService(ClipboardManager::class.java)?.setPrimaryClip(ClipData.newPlainText("NoHack", stage.code))
                copied = true
            }
            Waiting("パソコンからの提案を待っています")
            Text("コードに秘密は含まれません。", color = p.muted, style = Type.foot)
        }
        is SharedStage.Proposal -> Panel {
            Text("パソコンの画面の確認コードと同じか確かめてください。同じなら承認します。", color = p.muted, style = Type.sub, textAlign = TextAlign.Center)
            Text(
                stage.fingerprint,
                Modifier.fillMaxWidth().clip(RoundedCornerShape(14.dp)).background(p.fill).padding(vertical = 18.dp),
                color = p.text, fontSize = 26.sp, fontWeight = FontWeight.Bold, fontFamily = FontFamily.Monospace, textAlign = TextAlign.Center,
            )
            Text("${stage.devices} 台の端末で鍵を分けます", color = p.muted, style = Type.foot)
            Row(horizontalArrangement = Arrangement.spacedBy(10.dp)) {
                SecondaryButton("拒否", Modifier.weight(1f), danger = true, enabled = !shared.busy) { shared.reject() }
                PrimaryButton("承認", Modifier.weight(1f), enabled = !shared.busy) { shared.accept() }
            }
        }
        SharedStage.WaitingKeys -> Panel { Waiting("パソコンで鍵の作成を進めてください") }
        SharedStage.Ready -> {
            shared.requests.forEach { request ->
                Panel {
                    Text(headline(request), Modifier.fillMaxWidth(), color = p.text, style = Type.heading)
                    Row(Modifier.fillMaxWidth(), horizontalArrangement = Arrangement.spacedBy(12.dp), verticalAlignment = Alignment.CenterVertically) {
                        LetterAvatar(request.title.ifEmpty { "?" })
                        Column(Modifier.weight(1f)) {
                            Text(request.title.ifEmpty { "項目名はロック解除後に表示されます" }, color = p.text, style = Type.sub, fontWeight = FontWeight.SemiBold)
                            if (request.username.isNotEmpty()) Text(request.username, color = p.muted, style = Type.foot)
                        }
                    }
                    if (request.agent.isNotEmpty() || request.origin.isNotEmpty()) {
                        Column(Modifier.fillMaxWidth(), verticalArrangement = Arrangement.spacedBy(3.dp)) {
                            if (request.origin.isNotEmpty()) {
                                Text(request.origin, color = p.text, style = Type.foot, fontFamily = FontFamily.Monospace, maxLines = 2, overflow = TextOverflow.Ellipsis)
                            }
                            if (request.agent.isNotEmpty()) Text("依頼元（名乗り）: ${request.agent}", color = p.muted, style = Type.foot)
                            Text("サイトと依頼元は、パソコンからの申告です。", color = p.muted, style = Type.foot)
                        }
                    }
                    if (request.title.isEmpty() && !shared.unlocked) {
                        SecondaryButton("ロックを解除して項目名を見る", Modifier.fillMaxWidth(), icon = Icons.Outlined.Fingerprint, enabled = !shared.busy) { shared.unlock() }
                    }
                    Row(horizontalArrangement = Arrangement.spacedBy(10.dp)) {
                        SecondaryButton("拒否", Modifier.weight(1f), danger = true, enabled = !shared.busy) { shared.deny(request) }
                        PrimaryButton("許可", Modifier.weight(1f), icon = Icons.Outlined.Fingerprint, enabled = !shared.busy) { shared.approve(request) }
                    }
                    Text("あと ${request.secondsLeft} 秒で取り下げられます。許可すると、この項目 1 つだけがパソコンで開きます。", color = p.muted, style = Type.foot)
                }
            }
            Panel {
                Row(Modifier.fillMaxWidth(), horizontalArrangement = Arrangement.spacedBy(12.dp), verticalAlignment = Alignment.CenterVertically) {
                    Icon(Icons.Outlined.Key, null, tint = p.accent, modifier = Modifier.size(22.dp))
                    Column(Modifier.weight(1f)) {
                        Text("パソコンと鍵を分けて持っています", color = p.text, style = Type.sub, fontWeight = FontWeight.SemiBold)
                        Text(
                            if (shared.unlocked) "共有している項目: ${shared.itemCount} 件" else "依頼が届くと、ここに表示されます。",
                            color = p.muted, style = Type.foot,
                        )
                    }
                }
                Text("依頼を受け取れるのは、このアプリを開いている間だけです。", Modifier.fillMaxWidth(), color = p.muted, style = Type.foot)
            }
        }
    }
    shared.message?.let { Text(it, Modifier.fillMaxWidth(), color = p.muted, style = Type.foot, textAlign = TextAlign.Center) }
}
