package com.moontechnica.nohack

import android.app.Application
import android.content.ClipData
import android.content.ClipDescription
import android.content.ClipboardManager
import android.os.Build
import android.os.Handler
import android.os.Looper
import android.os.PersistableBundle
import android.os.SystemClock
import android.provider.Settings
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.setValue
import androidx.lifecycle.AndroidViewModel
import androidx.lifecycle.viewModelScope
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.Job
import kotlinx.coroutines.delay
import kotlinx.coroutines.isActive
import kotlinx.coroutines.launch
import kotlinx.coroutines.withContext
import uniffi.mobile_core.ApprovalDevice
import uniffi.mobile_core.Item
import uniffi.mobile_core.ItemForm
import uniffi.mobile_core.ItemSecret
import uniffi.mobile_core.MobileException
import uniffi.mobile_core.MobileVault
import uniffi.mobile_core.PairingPhase
import uniffi.mobile_core.PasskeyInfo
import uniffi.mobile_core.PendingApproval
import uniffi.mobile_core.RecoveryInfo
import uniffi.mobile_core.TotpCode
import uniffi.mobile_core.generatePassword
import java.io.File

sealed interface Screen {
    data object Loading : Screen
    data object Setup : Screen

    /** 復旧キット（利用者が保存する復旧断片）。保存は後回しにもできる。 */
    data class Shares(val info: RecoveryInfo) : Screen
    data object Locked : Screen
    data object Recover : Screen
    data object List : Screen
}

internal fun dataDir(app: Application) = File(app.noBackupFilesDir, "vault")

/**
 * 書きかけの追加・編集。`item` が null なら、新しい項目。
 * 画面ではなくここ（AppModel）に持つ。URL を写しにブラウザへ切り替えると施錠されるが、戻って解錠したら続きから書ける。
 * メモリの中だけに置き、保存・キャンセルしたときと、裏に回って 10 分たったときに消す。
 */
class Draft(val item: Item?) {
    var title by mutableStateOf(item?.title ?: "")
    var username by mutableStateOf(item?.username ?: "")
    var url by mutableStateOf(item?.url ?: "")
    var password by mutableStateOf("")
    var notes by mutableStateOf("")
    var totp by mutableStateOf("")

    /** 既存の項目の秘密（パスワード・メモ・2FA）を読み込めたか。読み込む前に保存すると、空で上書きしてしまう。 */
    var loaded by mutableStateOf(item == null)

    /** 読み込みに失敗した（やり直しのボタンを出す）。 */
    var loadFailed by mutableStateOf(false)

    /** 読み込みに失敗した理由（コアの文言）。null なら決まった文言を出す。 */
    var loadError by mutableStateOf<String?>(null)
}

/** 書きかけを残しておく時間。 */
private const val DRAFT_KEEP_MS = 10 * 60 * 1000L

/** ファイルを選ぶ OS の画面を開いている間、施錠を待つ時間。過ぎたら、選んでいる途中でも施錠する。 */
private const val PICKER_GRACE_MS = 3 * 60 * 1000L

/**
 * 画面の状態と、コア（MobileVault）への呼び出し。
 * 画面は鍵も Vault も持たない。パスワードを受け取るのは、編集画面を開いたときとコピーするときだけ。
 */
/** ClipDescription.EXTRA_IS_SENSITIVE（Android 13 で名前が付いた）。12 では無視されるだけ。 */
private const val EXTRA_IS_SENSITIVE = "android.content.extra.IS_SENSITIVE"

/** アプリの表示言語での文言。 */
internal fun AndroidViewModel.str(id: Int, vararg args: Any): String = getApplication<Application>().getString(id, *args)

class AppModel(app: Application) : AndroidViewModel(app) {
    var screen by mutableStateOf<Screen>(Screen.Loading)
        private set
    var items by mutableStateOf(listOf<Item>())
        private set
    var error by mutableStateOf<String?>(null)
    var notice by mutableStateOf<String?>(null)
        private set
    var busy by mutableStateOf(false)
        private set

    /** 復旧キットをまだ保存していない（一覧の上で知らせる）。 */
    var recoveryPending by mutableStateOf(false)
        private set

    /** 書きかけの追加・編集。あれば、一覧の代わりに編集画面を出す。 */
    var draft by mutableStateOf<Draft?>(null)
        private set

    /** ほかのパスワードマネージャーからの移行の途中。あれば、一覧の代わりに移行の画面を出す。 */
    var importFlow by mutableStateOf<ImportFlow?>(null)
        private set

    /** ファイルを選ぶ OS の画面を開いている間の、施錠を待つ期限（端末の起動からの経過時間）。0 なら開いていない。 */
    private var pickerUntil = 0L

    private var vault: MobileVault? = null
    private var didAutoUnlock = false
    private val main = Handler(Looper.getMainLooper())
    private val dropDraft = Runnable { draft = null }
    /** 書きかけを残したまま施錠した時刻（端末の起動からの経過時間）。施錠していなければ null。 */
    private var draftLockedAt: Long? = null
    private var clearClipboard: Runnable? = null

    init {
        try {
            val v = MobileVault(dataDir(app).path)
            vault = v
            screen = if (v.status().exists) Screen.Locked else Screen.Setup
        } catch (e: Exception) {
            error = app.getString(R.string.error_storage)
        }
    }

    /** 検証用: 本人確認を始めずに、指定の画面を見本として出す（確認用のビルドだけ）。 */
    fun preview(next: Screen, sample: List<Item>? = null, pending: Boolean = false) {
        if (!BuildConfig.DEBUG) return
        didAutoUnlock = true
        screen = next
        if (sample != null) items = sample
        recoveryPending = pending
    }

    /** 検証用: 移行の画面を、見本の状態で出す（確認用のビルドだけ）。 */
    fun previewImport(step: ImportStep, toShared: Boolean = false, expanded: Int? = null) {
        if (!BuildConfig.DEBUG) return
        importFlow = ImportFlow().also {
            it.step = step
            it.toShared = toShared
            it.expanded = expanded
        }
    }

    // 移行

    fun startImport() {
        importFlow = ImportFlow()
    }

    /** 移行を終える。読んだまま取り込んでいない項目は捨てる。 */
    fun endImport() {
        importFlow = null
        importCancelQuietly()
    }

    /** 移行の確かめ待ちを、この端末の Vault に保存する。保存した数を返す（失敗は null。理由は error に出る）。 */
    suspend fun importCommit(includeDuplicates: Boolean): UInt? {
        val count = core { it.importCommit(includeDuplicates) } ?: return null
        reload()
        fetchIcons()
        return count
    }

    /** ファイルを選ぶ OS の画面を開く直前に呼ぶ。その間だけ、裏に回っても施錠を待つ。 */
    fun pickerOpening() {
        pickerUntil = SystemClock.elapsedRealtime() + PICKER_GRACE_MS
    }

    fun pickerClosed() {
        pickerUntil = 0L
    }

    /** ファイルを選ぶ画面を開いているなら、施錠するまでの残りの時間。開いていなければ null。 */
    fun pickerGraceLeft(): Long? {
        // 一覧（移行のファイル選び）と、復旧キットの保存先選びの間だけ。
        if (pickerUntil == 0L || (screen != Screen.List && screen !is Screen.Shares)) return null
        val left = pickerUntil - SystemClock.elapsedRealtime()
        return if (left > 0) left else null
    }

    // 画面の切り替え

    fun go(next: Screen) {
        error = null
        screen = next
    }

    /** 施錠する。`manual` は利用者が押したとき。その場で本人確認を始めたりはしない（前面に戻ったときだけ始める）。 */
    fun lockNow(manual: Boolean = false) {
        pickerUntil = 0L
        // 移行の途中なら取りやめる（読んだパスワードを、施錠したあとまでメモリーに残さない）。
        if (importFlow != null) endImport()
        iconJob?.cancel()
        iconJob = null
        vault?.lock()
        items = emptyList()
        if (screen == Screen.List) screen = Screen.Locked
        didAutoUnlock = manual
        // 書きかけは、しばらくの間だけ残す。
        if (draft != null && draftLockedAt == null) {
            draftLockedAt = SystemClock.elapsedRealtime()
            main.postDelayed(dropDraft, DRAFT_KEEP_MS)
        }
    }

    /** 残す時間を過ぎた書きかけを消す（裏にいる間は、予約した消去が動かないことがある）。 */
    private fun expireDraft() {
        val since = draftLockedAt ?: return
        if (SystemClock.elapsedRealtime() - since >= DRAFT_KEEP_MS) endDraft()
    }

    /** 追加・編集を始める。 */
    fun startDraft(item: Item?) {
        draft = Draft(item)
    }

    /** 追加・編集を終える（保存した・キャンセルした・削除した）。 */
    fun endDraft() {
        main.removeCallbacks(dropDraft)
        draftLockedAt = null
        draft = null
    }

    /**
     * 編集する項目の秘密を読み込む。読み込めるまで、保存はさせない。
     * 解錠の直後は一覧の読み込みと重なるので、ほかの処理が終わるのを待ってから読む。
     */
    suspend fun loadDraft(): List<PasskeyInfo> {
        val d = draft ?: return emptyList()
        val item = d.item ?: return emptyList()
        d.loadFailed = false
        while (busy) delay(40)
        val keys = if (item.hasPasskey) passkeys(item.id) else emptyList()
        if (d.loaded) return keys
        while (busy) delay(40)
        val secret = secret(item.id)
        if (draft !== d) return keys
        if (secret != null) {
            d.password = secret.password
            d.notes = secret.notes
            d.totp = secret.totp
            d.loaded = true
        } else if (screen == Screen.List) {
            // 施錠で読めなかったときは、解錠のあとに読み直す。それ以外の失敗は、やり直しを出す。
            d.loadFailed = true
        }
        return keys
    }

    /** 前面に戻ったとき、施錠されていれば本人確認を始める（取り消されたら、ボタンで再開する）。 */
    fun becameActive() {
        expireDraft()
        if (screen == Screen.Locked && !didAutoUnlock) {
            didAutoUnlock = true
            unlock()
        }
    }

    // コアの呼び出し

    /** コアの処理を、画面を止めない別スレッドで実行する。失敗は画面に出す。 */
    private suspend fun <T> core(work: (MobileVault) -> T): T? {
        val v = vault ?: return null
        if (busy) return null
        busy = true
        error = null
        try {
            return withContext(Dispatchers.IO) { work(v) }
        } catch (e: MobileException.Locked) {
            items = emptyList()
            screen = Screen.Locked
        } catch (e: MobileException.Cancelled) {
            // 利用者が本人確認を取り消した。エラーとしては見せない。
        } catch (e: MobileException.Failed) {
            error = e.detail
        } catch (e: Exception) {
            error = str(R.string.error_failed)
        } finally {
            busy = false
        }
        return null
    }

    fun create() = viewModelScope.launch {
        val info = core { it.create() } ?: return@launch
        showRecovery(info)
    }

    fun unlock() = viewModelScope.launch {
        core { it.unlock() } ?: return@launch
        // 書きかけが残っていれば、続きから書ける（残す時間を過ぎていたら消す）。
        expireDraft()
        main.removeCallbacks(dropDraft)
        draftLockedAt = null
        screen = Screen.List
        reload()
        fetchIcons()
    }

    suspend fun reload() {
        vault?.let { v -> recoveryPending = withContext(Dispatchers.IO) { v.recoveryPending() } }
        core { it.list() }?.let { items = it }
    }

    fun refresh() = viewModelScope.launch { reload() }

    fun recover(shares: List<String>) = viewModelScope.launch {
        val info = core { it.recover(shares) } ?: return@launch
        showRecovery(info)
    }

    suspend fun save(id: String?, form: ItemForm): Boolean {
        val ok = core { v -> if (id != null) v.update(id, form) else v.add(form).let { } } != null
        if (ok) {
            reload()
            fetchIcons()
        }
        return ok
    }

    private var iconJob: Job? = null

    /**
     * ロゴもアイコンも無い項目のサイトから、アイコンを取りに行く（画面は止めない）。
     * 付けられたサイトがあるたびに、一覧を静かに読み直す。
     */
    private fun fetchIcons() {
        val v = vault ?: return
        val snapshot = items
        // 走っている途中なら、終わってから見る（同じサイトは二度取りに行かない）。
        val previous = iconJob
        iconJob = viewModelScope.launch {
            previous?.join()
            SiteIcons.fill(v, snapshot) { withContext(Dispatchers.Main) { quietReload() } }
        }
    }

    /** 画面の「処理中」を立てずに一覧だけ読み直す。施錠などで読めなければ何もしない。 */
    private suspend fun quietReload() {
        val v = vault ?: return
        if (screen != Screen.List) return
        val list = try { withContext(Dispatchers.IO) { v.list() } } catch (e: Exception) { return }
        if (screen == Screen.List) items = list
    }

    suspend fun delete(id: String): Boolean {
        val ok = core { it.delete(id) } != null
        if (ok) reload()
        return ok
    }

    suspend fun secret(id: String): ItemSecret? = core { it.reveal(id) }

    suspend fun passkeys(itemId: String): List<PasskeyInfo> = (core { it.passkeys() } ?: emptyList()).filter { it.itemId == itemId }

    suspend fun removePasskey(itemId: String, credentialId: ByteArray): Boolean {
        val ok = core { it.removePasskey(itemId, credentialId) } != null
        if (ok) reload()
        return ok
    }

    suspend fun totpCode(id: String): TotpCode? = core { it.totpCode(id) }

    fun generate(): String = generatePassword(20u)

    // 復旧キット

    /** 復旧キットの文章（保存する中身）。 */
    fun recoveryKit(info: RecoveryInfo): String = vault?.recoveryKit(info.manual, info.storedIn) ?: ""

    /** 復旧キットの画面を閉じる。`saved` なら、保存した（控えた）ことを覚える。 */
    fun finishRecovery(saved: Boolean) {
        val v = vault ?: return
        if (saved) v.confirmRecovery()
        recoveryPending = !saved && v.recoveryPending()
        error = null
        // 保存先の画面へ移っている間に施錠されていたら、解錠から。
        if (v.status().unlocked) {
            screen = Screen.List
            refresh()
        } else {
            items = emptyList()
            screen = Screen.Locked
        }
        if (saved) flash(str(R.string.kit_saved))
    }

    /** 一覧の知らせから。復旧鍵を作り直して、新しい復旧キットの画面を出す（古い断片は使えなくなる）。 */
    fun renewRecovery() = viewModelScope.launch {
        val info = core { it.refreshRecovery() } ?: return@launch
        // 控えるものがなくなっていたら、知らせを消すだけ。
        if (info.manual.isEmpty()) recoveryPending = false else screen = Screen.Shares(info)
    }

    private fun showRecovery(info: RecoveryInfo) {
        if (info.manual.isEmpty()) {
            screen = Screen.List
            flash(str(R.string.recovery_ready, info.storedIn.distinct().joinToString(str(R.string.list_separator))))
            refresh()
        } else {
            screen = Screen.Shares(info)
        }
    }

    // コピー

    /** 画面に出さない印を付けてクリップボードに置き、一定時間で消す。 */
    fun copy(text: String, label: String, clearAfter: Int = 30) {
        val clipboard = getApplication<Application>().getSystemService(ClipboardManager::class.java) ?: return
        val clip = ClipData.newPlainText("NoHack", text)
        clip.description.extras = PersistableBundle().apply { putBoolean(EXTRA_IS_SENSITIVE, true) }
        clipboard.setPrimaryClip(clip)
        clearClipboard?.let(main::removeCallbacks)
        val clear = Runnable {
            // 読める状態で、明らかに別のものに置き換わっているときだけ、残す。
            val current = try { clipboard.primaryClipDescription?.label } catch (e: Exception) { null }
            if (current == null || current == "NoHack") {
                try { clipboard.clearPrimaryClip() } catch (e: Exception) { }
            }
        }
        clearClipboard = clear
        main.postDelayed(clear, clearAfter * 1000L)
        flash(getApplication<Application>().resources.getQuantityString(R.plurals.copied_clears, clearAfter, label, clearAfter))
    }

    fun copyPassword(id: String) = viewModelScope.launch {
        val secret = secret(id) ?: return@launch
        copy(secret.password, str(R.string.label_password))
    }

    fun copyCode(id: String) = viewModelScope.launch {
        val code = totpCode(id) ?: return@launch
        // 残りわずかのコードは、貼る前に切れやすい。次のコードまで待たずに、残り時間を知らせる。
        val left = code.secondsLeft.toInt()
        copy(code.code, if (left <= 5) str(R.string.label_2fa_code_left, left) else str(R.string.label_2fa_code), 30)
    }

    fun flash(message: String) {
        notice = message
        viewModelScope.launch {
            delay(minOf(3 + message.length / 12, 12) * 1000L)
            if (notice == message) notice = null
        }
    }
}

/** 承認の期限を見るときに許す、端末とパソコンの時計のずれ。 */
private const val CLOCK_SLACK_MS = 120_000uL

sealed interface PairState {
    data object Unpaired : PairState

    /** パソコンで確認されるのを待っている。`sas` はパソコンの画面と見比べる 6 桁（再起動後は不明）。 */
    data class Pairing(val sas: String?) : PairState
    data object Paired : PairState
}

/**
 * この端末を「パソコンの操作を承認する端末」として使う。
 * 署名は端末の鍵ストアの鍵で行い、使うたびに本人確認を求める（コア側）。
 */
class ApprovalModel(app: Application) : AndroidViewModel(app) {
    var state by mutableStateOf<PairState>(PairState.Unpaired)
        private set
    var pending by mutableStateOf(listOf<PendingApproval>())
        private set
    var message by mutableStateOf<String?>(null)
        private set
    var busy by mutableStateOf(false)
        private set

    /** 承認の画面を出しているか（どの画面のボタンからでも開ける）。 */
    var sheet by mutableStateOf(false)

    /** 鍵を分けて持つ側（SharedModel）で待っている依頼の数。ボタンの印に足す。 */
    var extraWaiting by mutableStateOf(0)

    /** 承認・拒否を済ませた依頼。問い合わせの途中結果に古い一覧が混ざっても、再び出さない。 */
    private val handled = mutableSetOf<String>()
    private val device: ApprovalDevice? = try { ApprovalDevice(File(dataDir(app), "approval").path) } catch (e: Exception) { null }
    private var poller: Job? = null
    private var previewing = false
    /** 最後に出した、問い合わせの失敗の知らせ。 */
    private var pollError: String? = null

    /** 検証用: 見本の状態を出す。パソコンには問い合わせない（確認用のビルドだけ）。 */
    fun preview(next: PairState, items: List<PendingApproval> = emptyList(), note: String? = null, working: Boolean = false) {
        if (!BuildConfig.DEBUG) return
        previewing = true
        stop()
        state = next
        pending = items
        message = note
        busy = working
        sheet = true
    }

    init {
        // 確認済みかは、問い合わせて決める。
        if (device?.isPaired() == true) state = PairState.Pairing(null)
    }

    val available: Boolean get() = device != null

    /** 前面にいる間だけ、パソコンに問い合わせる（アプリを閉じている間の通知は未対応）。 */
    fun start() {
        if (poller != null || device == null || previewing) return
        poller = viewModelScope.launch {
            while (isActive) {
                tick()
                delay(1500)
            }
        }
    }

    fun stop() {
        poller?.cancel()
        poller = null
    }

    private fun text(e: Exception): String? = when (e) {
        is MobileException.Cancelled -> null
        is MobileException.Failed -> e.detail
        else -> str(R.string.error_failed)
    }

    private suspend fun <T> io(work: (ApprovalDevice) -> T): T = withContext(Dispatchers.IO) { work(device!!) }

    private suspend fun tick() {
        if (device == null) return
        when (val s = state) {
            PairState.Unpaired -> return
            is PairState.Pairing -> try {
                when (io { it.pairingPhase() }) {
                    PairingPhase.CONFIRMED -> {
                        state = PairState.Paired
                        message = str(R.string.pair_done)
                    }
                    PairingPhase.REJECTED -> {
                        state = PairState.Unpaired
                        message = str(R.string.pair_rejected)
                    }
                    PairingPhase.UNKNOWN -> {
                        state = PairState.Unpaired
                        message = str(R.string.pair_expired)
                        io { it.forget() }
                    }
                    PairingPhase.WAITING -> state = PairState.Pairing(s.sas)
                }
            } catch (e: Exception) {
                text(e)?.let { message = it }
            }
            PairState.Paired -> try {
                // 端末の時計がずれていても依頼が消えないように、期限は 2 分の余裕を見る（期限切れはパソコンが断る）。
                val now = System.currentTimeMillis().toULong()
                pending = io { it.pending() }.filter { it.expiresAtMs + CLOCK_SLACK_MS > now && it.requestId !in handled }
                // 問い合わせの失敗（つながらないなど）の知らせは、つながったら消す。
                if (message != null && message == pollError) message = null
                pollError = null
            } catch (e: Exception) {
                pending = emptyList()
                text(e)?.let { message = it; pollError = it }
            }
        }
    }

    fun pair(code: String) {
        if (device == null || busy) return
        busy = true
        message = null
        val app = getApplication<Application>()
        val name = Settings.Global.getString(app.contentResolver, Settings.Global.DEVICE_NAME) ?: Build.MODEL
        viewModelScope.launch {
            try {
                state = PairState.Pairing(io { it.beginPairing(code.trim(), name) })
            } catch (e: Exception) {
                message = text(e)
            } finally {
                busy = false
            }
        }
    }

    fun approve(item: PendingApproval) = answer(item, approve = true)

    fun deny(item: PendingApproval) = answer(item, approve = false)

    private fun answer(item: PendingApproval, approve: Boolean) {
        if (device == null || busy) return
        busy = true
        viewModelScope.launch {
            try {
                // 承認は、画面に出した中身（H）に対してだけ。中身が変わっていたら、コアが断る。
                io { if (approve) it.approve(item.requestId, item.hash) else it.deny(item.requestId) }
                handled += item.requestId
                pending = pending.filter { it.requestId != item.requestId }
            } catch (e: Exception) {
                message = text(e)
                if (approve) tick()
            } finally {
                busy = false
            }
        }
    }

    fun unpair() {
        viewModelScope.launch {
            if (device != null) io { it.forget() }
            state = PairState.Unpaired
            pending = emptyList()
            message = null
        }
    }
}
