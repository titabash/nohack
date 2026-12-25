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
import android.os.SystemClock
import androidx.lifecycle.AndroidViewModel
import androidx.lifecycle.viewModelScope
import com.google.zxing.BarcodeFormat
import com.google.zxing.qrcode.QRCodeWriter
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.Job
import kotlinx.coroutines.delay
import kotlinx.coroutines.isActive
import kotlinx.coroutines.launch
import kotlinx.coroutines.sync.Mutex
import kotlinx.coroutines.sync.withLock
import kotlinx.coroutines.withContext
import uniffi.mobile_core.siteName
import uniffi.mobile_core.DecryptRequest
import uniffi.mobile_core.ImportChoice
import uniffi.mobile_core.ImportPreview
import uniffi.mobile_core.Item
import uniffi.mobile_core.ItemForm
import uniffi.mobile_core.ItemSecret
import uniffi.mobile_core.MobileException
import uniffi.mobile_core.SharedDevice
import uniffi.mobile_core.TotpCode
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

/** 共有の項目の操作の失敗。`key` はどの操作か（"password:<id>" など）。`text` はコアの文言。 */
data class SharedFailure(val key: String, val text: String)

/** 詳細の画面に出している確認コード。`at` は受け取った時刻（端末の起動からの経過時間）。 */
data class SharedCode(val id: String, val code: TotpCode, val at: Long) {
    fun secondsLeft(now: Long = SystemClock.elapsedRealtime()): Int = code.secondsLeft.toInt() - ((now - at) / 1000).toInt()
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

    /** パソコンと共有の項目（共有の Vault を解錠している間だけ）。 */
    var items by mutableStateOf(listOf<Item>())
        private set
    /** 詳細の画面で開いている共有の項目。 */
    var opened by mutableStateOf<Item?>(null)
        private set
    /** 共有の項目の書きかけ。施錠したら捨てる（共有の Vault は、裏に回るとすぐ施錠する）。 */
    var draft by mutableStateOf<Draft?>(null)
        private set
    /** パソコンに頼んでいる最中の操作（"password:<id>" など）。同時には 1 つだけ。 */
    var working by mutableStateOf<String?>(null)
        private set
    var failure by mutableStateOf<SharedFailure?>(null)
    var code by mutableStateOf<SharedCode?>(null)
        private set

    private val device: SharedDevice? = try { SharedDevice(File(dataDir(app), "shared").path) } catch (e: Exception) { null }
    private var poller: Job? = null
    /** 他の端末からの変更を待つ仕事（前面にいて、解錠している間だけ回す）。 */
    private var watcher: Job? = null
    /** 一覧を最後に読んだときの変更の回数。違っていたら読み直す。 */
    @Volatile private var seenChanges: ULong? = null
    private val itemsLock = Mutex()
    /** 検証用: 中継を使わず、同じネットワークの中だけでつなぐ。 */
    var directOnly = false

    val available: Boolean get() = device != null
    private var previewing = false

    /** 検証用: 見本の状態を出す。パソコンとは通信しない（確認用のビルドだけ）。 */
    fun preview(next: SharedStage, items: List<DecryptRequest> = emptyList(), open: Boolean = false, count: Int = 0, sample: List<Item> = emptyList()) {
        if (!BuildConfig.DEBUG) return
        previewing = true
        poller?.cancel()
        poller = null
        watcher?.cancel()
        watcher = null
        stage = next
        requests = items
        unlocked = open
        this.items = sample
        itemCount = if (sample.isNotEmpty()) sample.size else count
    }

    /** 検証用: 共有の項目の詳細を、見本の状態で出す（確認用のビルドだけ）。 */
    fun previewDetail(item: Item, fail: SharedFailure? = null, shownCode: TotpCode? = null) {
        if (!BuildConfig.DEBUG || !previewing) return
        opened = item
        failure = fail
        code = shownCode?.let { SharedCode(item.id, it, SystemClock.elapsedRealtime()) }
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
            if (!status.started) return@withContext Snapshot(SharedStage.Off, emptyList(), false)
            runCatching { d.tick() }
            val proposal = d.proposal()
            val next = when {
                status.ready -> SharedStage.Ready
                proposal != null -> SharedStage.Proposal(proposal.fingerprint, proposal.devices)
                status.approved -> SharedStage.WaitingKeys
                else -> SharedStage.Code(runCatching { d.pairingCode() }.getOrDefault(""))
            }
            Snapshot(next, d.pending(), status.unlocked)
        }.let {
            // 検証用: エミュレーターの画面からコードを写せないので、ログに出す（コードに秘密は含まれない）。
            if (BuildConfig.DEBUG && it.stage is SharedStage.Code && stage !is SharedStage.Code) android.util.Log.d("NoHackShared", "code ${it.stage.code}")
            stage = it.stage
            requests = it.requests
            unlocked = it.unlocked
        }
        // 一覧は、変更の回数が増えたときだけ読み直す（毎秒は読まない）。
        if (unlocked) syncItems() else clearItems()
    }

    private class Snapshot(val stage: SharedStage, val requests: List<DecryptRequest>, val unlocked: Boolean)

    /** 変更の回数が前に読んだときと違えば、一覧を読み直す。 */
    private suspend fun syncItems() {
        val d = device ?: return
        if (previewing) return
        itemsLock.withLock {
            val list = withContext(Dispatchers.IO) {
                val count = d.changes()
                if (count == seenChanges) return@withContext null
                runCatching { d.list() }.getOrNull()?.also { seenChanges = count }
            } ?: return
            items = list
            itemCount = list.size
            // 開いている項目は新しい中身に差し替える。ほかの端末で削除されていたら閉じる。
            opened = opened?.let { o -> list.find { it.id == o.id } }
        }
    }

    private fun clearItems() {
        seenChanges = null
        items = emptyList()
        itemCount = 0
        opened = null
        draft = null
        code = null
        failure = null
    }

    /**
     * 前面にいる間、ほかの端末（パソコン）の変更の知らせを待ち、届いたら一覧を読み直す。
     * 待つ処理（waitForChanges）は止められないので、裏のスレッドで 5 秒ずつ待つ。
     */
    fun resume() {
        val d = device ?: return
        if (previewing || watcher?.isActive == true) return
        val previous = watcher
        watcher = viewModelScope.launch {
            // 前の待ちが残っていれば、終わるのを待つ（二重に待たない）。
            previous?.join()
            while (isActive) {
                if (stage != SharedStage.Ready || !unlocked) {
                    delay(1000)
                    continue
                }
                val began = SystemClock.elapsedRealtime()
                withContext(Dispatchers.IO) { runCatching { d.waitForChanges(5000u) } }
                if (!isActive) break
                syncItems()
                // すぐ戻ってくる場合でも、空回りしない。
                val spent = SystemClock.elapsedRealtime() - began
                if (spent < 250) delay(250 - spent)
            }
        }
    }

    fun pause() {
        watcher?.cancel()
    }

    fun begin() = run { it.start(directOnly) }
    fun accept() = run { it.acceptProposal() }
    fun reject() = run { it.rejectProposal() }
    fun unlock() = run { it.unlock() }
    fun lock() {
        device?.lock()
        unlocked = false
        if (!previewing) clearItems()
    }

    // 共有の項目

    /** パソコンの協力が要る操作を、裏のスレッドで行う。失敗はコアの文言で返す（取り消しは null）。 */
    private suspend fun <T> attempt(key: String, work: (SharedDevice) -> T): Result<T> {
        val d = device ?: return Result.failure(IllegalStateException())
        if (previewing || working != null) return Result.failure(IllegalStateException())
        working = key
        try {
            return Result.success(withContext(Dispatchers.IO) { work(d) })
        } catch (e: Exception) {
            if (e is MobileException.Locked) refresh()
            return Result.failure(e)
        } finally {
            working = null
        }
    }

    /** 失敗を、画面に出す知らせにする。 */
    private suspend fun <T> ask(key: String, work: (SharedDevice) -> T): T? {
        failure = null
        return attempt(key, work).onFailure { e -> if (e is Exception) text(e)?.let { failure = SharedFailure(key, it) } }.getOrNull()
    }

    fun open(item: Item) {
        failure = null
        code = null
        opened = item
    }

    fun close() {
        opened = null
        code = null
        failure = null
    }

    /** パスワードを開いて、`copy` に渡す（クリップボードの扱いは AppModel にそろえる）。 */
    fun copyPassword(id: String, copy: (String) -> Unit) = viewModelScope.launch {
        ask("password:$id") { it.reveal(id).password }?.let(copy)
    }

    /** 確認コードを受け取る。`copy` があれば、そのままコピーする。 */
    fun fetchCode(id: String, copy: ((TotpCode) -> Unit)? = null) = viewModelScope.launch {
        val got = ask("totp:$id") { it.totpCode(id) } ?: return@launch
        code = SharedCode(id, got, SystemClock.elapsedRealtime())
        copy?.invoke(got)
    }

    /** 期限の切れたコードを片づける。 */
    fun dropCode() {
        code = null
    }

    fun startDraft(item: Item?) {
        failure = null
        draft = Draft(item)
    }

    fun endDraft() {
        draft = null
    }

    /** 編集する項目の秘密を、パソコンの協力で読み込む。読めるまで保存させない。 */
    suspend fun loadDraft(d: Draft) {
        val item = d.item ?: return
        if (d.loaded) return
        // 検証用の見本では、パソコンに頼まずに空の秘密で開く。
        if (previewing) {
            d.loaded = true
            return
        }
        // ほかの操作が終わるのを待つ。
        while (working != null) delay(40)
        d.loadFailed = false
        d.loadError = null
        attempt("load:${item.id}") { it.reveal(item.id) }
            .onSuccess { secret: ItemSecret ->
                if (draft !== d) return
                d.password = secret.password
                d.notes = secret.notes
                d.totp = secret.totp
                d.loaded = true
            }
            .onFailure { e ->
                if (draft !== d) return
                d.loadFailed = true
                d.loadError = (e as? Exception)?.let(::text)
            }
    }

    suspend fun save(id: String?, form: ItemForm): Boolean {
        val ok = ask("save") { it.save(id, form) } != null
        if (ok) syncItems()
        return ok
    }

    /** 詳細の画面から削除する（画面を閉じても続ける）。 */
    fun deleteLater(id: String) = viewModelScope.launch { delete(id) }

    suspend fun delete(id: String): Boolean {
        val ok = ask("delete:$id") { it.delete(id) } != null
        if (ok) {
            if (opened?.id == id) close()
            syncItems()
        }
        return ok
    }

    /** 移行の中身を読み、パソコンと共有の Vault の今の項目と比べる（サイトとユーザー名で。パスキーは保存できない）。 */
    suspend fun importPreview(data: ByteArray): Result<ImportPreview> = attempt("import-read") { it.importPreview(data) }

    /** 移行の確かめ待ちを、パソコンと共有の Vault に保存する。保存（追加・変更）した数を返す。 */
    suspend fun importCommit(conflicts: ImportChoice): Result<UInt> {
        val result = attempt("import") { it.importCommit(conflicts) }
        if (result.isSuccess) syncItems()
        return result
    }

    /** 失敗を、画面に出す文言にする（取り消しは null）。 */
    fun describe(e: Throwable): String? = if (e is Exception) text(e) else getApplication<Application>().getString(R.string.error_failed)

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

private val agentKinds = setOf("agent_fill", "agent_signup", "agent_2fa", "agent_2fa_replace", "passkey_get", "passkey_create")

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
