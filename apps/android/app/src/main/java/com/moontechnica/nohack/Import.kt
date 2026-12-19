package com.moontechnica.nohack

import android.content.Context
import android.net.Uri
import androidx.activity.compose.BackHandler
import androidx.activity.compose.rememberLauncherForActivityResult
import androidx.activity.result.contract.ActivityResultContracts
import androidx.compose.foundation.background
import androidx.compose.foundation.border
import androidx.compose.foundation.clickable
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Box
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.IntrinsicSize
import androidx.compose.foundation.layout.PaddingValues
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.Spacer
import androidx.compose.foundation.layout.fillMaxHeight
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.height
import androidx.compose.foundation.layout.heightIn
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.safeDrawingPadding
import androidx.compose.foundation.layout.size
import androidx.compose.foundation.lazy.LazyColumn
import androidx.compose.foundation.lazy.items
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.selection.selectable
import androidx.compose.foundation.selection.toggleable
import androidx.compose.foundation.shape.CircleShape
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.foundation.verticalScroll
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.automirrored.outlined.ArrowBack
import androidx.compose.material.icons.automirrored.outlined.KeyboardArrowRight
import androidx.compose.material.icons.filled.Check
import androidx.compose.material.icons.filled.Warning
import androidx.compose.material.icons.outlined.ExpandLess
import androidx.compose.material.icons.outlined.ExpandMore
import androidx.compose.material.icons.outlined.FileOpen
import androidx.compose.material.icons.outlined.Key
import androidx.compose.material.icons.outlined.Laptop
import androidx.compose.material.icons.outlined.PhoneAndroid
import androidx.compose.material.icons.outlined.Pin
import androidx.compose.material.icons.outlined.Shield
import androidx.compose.material.icons.outlined.SwapHoriz
import androidx.compose.material3.CircularProgressIndicator
import androidx.compose.material3.Icon
import androidx.compose.material3.Text
import androidx.compose.runtime.Composable
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.rememberCoroutineScope
import androidx.compose.runtime.setValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.draw.alpha
import androidx.compose.ui.draw.clip
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.graphics.vector.ImageVector
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.res.pluralStringResource
import androidx.compose.ui.res.stringResource
import androidx.compose.ui.semantics.Role
import androidx.compose.ui.semantics.clearAndSetSemantics
import androidx.compose.ui.semantics.heading
import androidx.compose.ui.semantics.semantics
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.text.style.TextAlign
import androidx.compose.ui.text.style.TextOverflow
import androidx.compose.ui.unit.dp
import androidx.compose.ui.unit.sp
import androidx.lifecycle.viewModelScope
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.launch
import kotlinx.coroutines.withContext
import uniffi.mobile_core.ImportChoice
import uniffi.mobile_core.ImportPreview
import uniffi.mobile_core.ImportSample
import uniffi.mobile_core.ImportStatus
import uniffi.mobile_core.MobileException
import uniffi.mobile_core.brandIcon
import java.io.InputStream

/** 移行の段階。 */
sealed interface ImportStep {
    data object Pick : ImportStep

    /** 読んでいる（`direct` は OS の仕組みで受け取っている最中）。 */
    data class Reading(val direct: Boolean = false) : ImportStep
    data class Preview(val preview: ImportPreview) : ImportStep
    data class Done(val count: Int, val direct: Boolean = false) : ImportStep
}

/**
 * ほかのパスワードマネージャーからの移行の途中の状態。AppModel が持つ（画面の回転でも消えない）。
 * ファイルの中身はここに持たない。持つのは、選んだファイルの場所（Uri）だけ。
 * 直接受け取った中身（CXF）は、取り込み先を変えたときに読み直すため、移行を終えるまでメモリーにだけ置く（終えるときに 0 で消す）。
 * 読んだ項目はコアのメモリーにだけあり、取り込むか取りやめるまで残る。
 */
class ImportFlow {
    var step by mutableStateOf<ImportStep>(ImportStep.Pick)

    /** 選んだファイル。取り込み先を変えたときに、読み直すのに使う。 */
    var uri: Uri? = null

    /** 直接受け取った中身（UTF-8 の CXF）。ファイルから読んだときは null。 */
    var direct: ByteArray? = null
        private set

    /** 書き出したアプリの名前（直接受け取ったとき。分かれば）。 */
    var fromApp: String? = null
        private set

    /** 取り込み先がパソコンと共有の Vault か。既定はこの端末。 */
    var toShared by mutableStateOf(false)

    /** パスワードが違う（共有の Vault では、サイトとユーザー名が同じ）項目の扱い。既定は両方残す。 */
    var conflicts by mutableStateOf(ImportChoice.KEEP_BOTH)

    /** 手順を開いている移行元（一覧の番号）。 */
    var expanded by mutableStateOf<Int?>(null)

    /** 読み直し・取り込みの最中。 */
    var working by mutableStateOf(false)
    var error by mutableStateOf<String?>(null)

    fun received(data: ByteArray, app: String?) {
        wipe()
        uri = null
        direct = data
        fromApp = app
    }

    /** 直接受け取った中身を 0 で消して手放す。 */
    fun wipe() {
        direct?.fill(0)
        direct = null
        fromApp = null
    }
}

/** 移行元の製品と、書き出しの手順（パソコン版と同じ並び。Android では Google パスワード マネージャーを先頭に）。 */
private class ImportSource(val name: String, val site: String, val steps: Int)

@Composable
private fun importSources(): List<ImportSource> = listOf(
    ImportSource(stringResource(R.string.import_source_google), "https://google.com", R.string.import_steps_google),
    ImportSource("1Password", "https://1password.com", R.string.import_steps_1password),
    ImportSource("Bitwarden", "https://bitwarden.com", R.string.import_steps_bitwarden),
    ImportSource(stringResource(R.string.import_source_apple), "https://apple.com", R.string.import_steps_apple),
    ImportSource("Firefox", "https://firefox.com", R.string.import_steps_firefox),
    ImportSource("LastPass", "https://lastpass.com", R.string.import_steps_lastpass),
    ImportSource("Dashlane", "https://dashlane.com", R.string.import_steps_dashlane),
    ImportSource("Proton Pass", "https://proton.me", R.string.import_steps_proton),
    ImportSource("KeePassXC", "https://keepassxc.org", R.string.import_steps_keepassxc),
    ImportSource(stringResource(R.string.import_source_other), "", R.string.import_steps_other),
)

/** 選べるファイルの種類。1PUX は種類が付かないことが多いので、octet-stream も含める。 */
private val IMPORT_TYPES = arrayOf(
    "text/csv", "text/comma-separated-values", "application/json", "application/zip", "text/plain", "application/octet-stream",
)

/** コアが読める大きさの上限（コアの MAX_FILE_BYTES と同じ）。これを超えるファイルは、メモリーに読み込まない。 */
private const val MAX_IMPORT_BYTES = 64 * 1024 * 1024

private class TooLarge : Exception()

/**
 * ファイルの中身を、上限まで読む。途中で大きくした古い入れ物は、捨てる前に 0 で消す。
 * 返した配列は、使い終わったら呼び出し側で 0 で消すこと。
 */
private fun readLimited(input: InputStream): ByteArray {
    var buf = ByteArray(64 * 1024)
    var n = 0
    while (true) {
        if (n == buf.size) {
            if (buf.size > MAX_IMPORT_BYTES) {
                buf.fill(0)
                throw TooLarge()
            }
            val next = buf.copyOf(minOf(buf.size * 2, MAX_IMPORT_BYTES + 1))
            buf.fill(0)
            buf = next
        }
        val read = input.read(buf, n, buf.size - n)
        if (read < 0) break
        n += read
    }
    if (n > MAX_IMPORT_BYTES) {
        buf.fill(0)
        throw TooLarge()
    }
    val out = buf.copyOf(n)
    buf.fill(0)
    return out
}

/** 選んだファイルを読む（画面は止めない）。ファイルはアプリの保存場所に写さず、中身はログにも出さない。返した配列は 0 で消すこと。 */
private suspend fun readFile(context: Context, uri: Uri): Result<ByteArray> = withContext(Dispatchers.IO) {
    try {
        val data = context.contentResolver.openInputStream(uri)?.use(::readLimited)
        if (data != null) Result.success(data) else Result.failure(Exception(context.getString(R.string.import_read_failed)))
    } catch (e: TooLarge) {
        Result.failure(Exception(context.getString(R.string.import_too_large)))
    } catch (e: Exception) {
        Result.failure(Exception(context.getString(R.string.import_read_failed)))
    }
}

/**
 * 読んだ中身（ファイル・CXF）を、取り込み先の今の項目と比べる（コアが読む）。中身は消さない（呼び出し側で消す）。
 * この端末はパスワードまで比べ、パソコンと共有の Vault はサイトとユーザー名で比べる。
 */
private suspend fun previewFor(context: Context, data: ByteArray, toShared: Boolean, model: AppModel, shared: SharedModel): Result<ImportPreview> {
    val fallback = context.getString(R.string.import_read_failed)
    if (toShared) {
        return shared.importPreview(data).fold(
            { Result.success(it) },
            { Result.failure(Exception(if (it is MobileException.Failed) it.detail else shared.describe(it) ?: fallback)) },
        )
    }
    return withContext(Dispatchers.IO) {
        try {
            Result.success(model.importPreview(data))
        } catch (e: MobileException.Failed) {
            Result.failure(Exception(e.detail))
        } catch (e: Exception) {
            Result.failure(Exception(fallback))
        }
    }
}

@Composable
fun ImportScreen(model: AppModel, shared: SharedModel, flow: ImportFlow) {
    val context = LocalContext.current
    val scope = rememberCoroutineScope()
    val canReceive = remember { DirectTransfer.available(context) }

    /** 読んだ結果を画面に出す。読んでいる間に閉じられていたら、読んだ分を捨てる。 */
    fun show(result: Result<ImportPreview>, previous: ImportStep) {
        if (model.importFlow !== flow) {
            importCancelQuietly()
            flow.wipe()
            return
        }
        flow.working = false
        result.onSuccess {
            flow.conflicts = ImportChoice.KEEP_BOTH
            flow.step = ImportStep.Preview(it)
        }.onFailure {
            flow.error = it.message
            if (previous is ImportStep.Preview) {
                flow.step = previous
            } else {
                flow.wipe()
                flow.step = ImportStep.Pick
            }
        }
    }

    fun load(uri: Uri) {
        flow.wipe()
        flow.uri = uri
        flow.error = null
        flow.working = true
        val previous = flow.step
        if (previous !is ImportStep.Preview) flow.step = ImportStep.Reading()
        scope.launch {
            val result = readFile(context, uri).fold(
                { data ->
                    try {
                        previewFor(context, data, flow.toShared, model, shared)
                    } finally {
                        data.fill(0)
                    }
                },
                { Result.failure(it) },
            )
            show(result, previous)
        }
    }

    /** 取り込み先を変えたときに、同じ中身を読み直す。 */
    fun reread() {
        val data = flow.direct
        if (data == null) {
            flow.uri?.let(::load)
            return
        }
        flow.error = null
        flow.working = true
        val previous = flow.step
        scope.launch { show(previewFor(context, data, flow.toShared, model, shared), previous) }
    }

    val readFailed = stringResource(R.string.import_read_failed)
    val directNone = stringResource(R.string.import_direct_none)
    val directUnsupported = stringResource(R.string.import_direct_unsupported)
    val directFailed = stringResource(R.string.import_direct_failed)
    val picker = rememberLauncherForActivityResult(ActivityResultContracts.OpenDocument()) { uri ->
        model.pickerClosed()
        if (uri != null) load(uri)
    }

    fun choose() {
        flow.error = null
        // ファイルを選ぶ画面（OS）へ移っている間は、すぐには施錠しない（期限つき。MainActivity）。
        model.pickerOpening()
        try {
            picker.launch(IMPORT_TYPES)
        } catch (e: Exception) {
            model.pickerClosed()
            flow.error = readFailed
        }
    }

    /** OS の画面で書き出し元のアプリを選んでもらい、直接受け取る。 */
    fun receive() {
        flow.error = null
        flow.working = true
        flow.step = ImportStep.Reading(direct = true)
        // OS の受け渡しの画面へ移っている間も、ファイルを選ぶときと同じ期限つきで施錠を待つ。
        model.pickerOpening()
        // 画面が作り直されても受け取りを続けられるよう、画面ではなく AppModel の寿命で待つ。
        model.viewModelScope.launch {
            val received = try {
                DirectTransfer.receive(context)
            } catch (e: DirectTransfer.FailedException) {
                null.also {
                    if (model.importFlow === flow) {
                        flow.working = false
                        flow.step = ImportStep.Pick
                        flow.error = when (e.reason) {
                            DirectTransfer.Failure.Cancelled -> null
                            DirectTransfer.Failure.NoExporter -> directNone
                            DirectTransfer.Failure.Unsupported -> directUnsupported
                            DirectTransfer.Failure.Failed -> directFailed
                        }
                    }
                }
            } finally {
                model.pickerClosed()
            }
            if (received == null) return@launch
            if (model.importFlow !== flow) {
                received.data.fill(0)
                return@launch
            }
            flow.received(received.data, received.appLabel)
            show(previewFor(context, received.data, flow.toShared, model, shared), ImportStep.Pick)
        }
    }

    /** 読んだ項目を捨てて、移行の方法を選ぶところへ戻る。 */
    fun startOver() {
        importCancelQuietly()
        flow.wipe()
        flow.step = ImportStep.Pick
        flow.error = null
    }

    fun back() {
        when (flow.step) {
            is ImportStep.Preview -> startOver()
            else -> model.endImport()
        }
    }
    BackHandler(enabled = !flow.working || flow.step is ImportStep.Reading, onBack = ::back)

    Column(Modifier.fillMaxSize().topGlow(300.dp, 0.5f).safeDrawingPadding()) {
        TopBar(
            stringResource(R.string.import_bar_title),
            leading = { BarButton(Icons.AutoMirrored.Outlined.ArrowBack, stringResource(R.string.back), onClick = ::back) },
        )
        when (val step = flow.step) {
            ImportStep.Pick, is ImportStep.Reading -> PickStep(
                flow, reading = step as? ImportStep.Reading, canReceive = canReceive, choose = ::choose, receive = ::receive,
            )
            is ImportStep.Preview -> PreviewStep(
                flow, step.preview, shared,
                choose = { toShared ->
                    if (toShared != flow.toShared && !flow.working) {
                        flow.toShared = toShared
                        reread()
                    }
                },
                chooseAnother = {
                    // ファイルなら選び直す画面をすぐ出す。直接受け取ったときは、方法を選ぶところへ戻る。
                    val direct = flow.direct != null
                    startOver()
                    if (!direct) choose()
                },
                commit = {
                    flow.error = null
                    flow.working = true
                    scope.launch {
                        val choice = flow.conflicts
                        val direct = flow.direct != null
                        val count = if (flow.toShared) {
                            shared.importCommit(choice).onFailure { flow.error = shared.describe(it) }.getOrNull()
                        } else {
                            model.importCommit(choice)
                        }
                        flow.working = false
                        if (count != null) {
                            // 取り込んだら、受け取った中身はもう要らない。
                            flow.wipe()
                            flow.step = ImportStep.Done(count.toInt(), direct)
                        } else if (flow.error == null && !flow.toShared) {
                            // この端末の Vault の失敗は、画面の下の知らせ（model.error）に出る。
                            flow.error = model.error?.also { model.error = null }
                        }
                    }
                },
            )
            is ImportStep.Done -> DoneStep(step.count, step.direct) { model.endImport() }
        }
    }
}

/** 取りやめ（読んだ項目を捨てる）。失敗しても画面には出さない。 */
internal fun importCancelQuietly() {
    runCatching { uniffi.mobile_core.importCancel() }
}

@Composable
private fun PickStep(flow: ImportFlow, reading: ImportStep.Reading?, canReceive: Boolean, choose: () -> Unit, receive: () -> Unit) {
    val p = LocalPalette.current
    val sources = importSources()
    Column(Modifier.fillMaxSize()) {
        Column(
            Modifier.weight(1f).verticalScroll(rememberScrollState()).padding(horizontal = 20.dp).padding(top = 4.dp, bottom = 16.dp),
            verticalArrangement = Arrangement.spacedBy(16.dp),
        ) {
            Text(stringResource(R.string.import_title), Modifier.semantics { heading() }, color = p.text, style = Type.title)
            Text(stringResource(if (canReceive) R.string.import_text_direct else R.string.import_text), color = p.muted, style = Type.sub)
            // OS の仕組みで直接受け取れる端末では、こちらを先に勧める（パスキーも移せる）。
            if (canReceive) {
                DirectOption(receiving = reading?.direct == true, enabled = reading == null, onClick = receive)
            }
            // 直接受け取るときもファイルのときも、中身は端末の外へ出さない。
            NoteRow(
                Icons.Outlined.Shield, stringResource(if (canReceive) R.string.import_on_device_direct else R.string.import_on_device),
                p.accent, p.brandSoft, p.brandLine,
            )
            SectionLabel(stringResource(R.string.import_sources_label), Modifier.padding(top = 4.dp))
            CardBox(spacing = 0.dp, padding = 0.dp) {
                sources.forEachIndexed { index, source ->
                    if (index > 0) CardLine()
                    SourceRow(source, open = flow.expanded == index) { flow.expanded = if (flow.expanded == index) null else index }
                }
            }
        }
        Column(Modifier.padding(horizontal = 20.dp).padding(top = 8.dp, bottom = 16.dp), verticalArrangement = Arrangement.spacedBy(10.dp)) {
            flow.error?.let { ErrorRow(it) }
            val fileReading = reading != null && !reading.direct
            val label = stringResource(if (fileReading) R.string.import_reading else R.string.import_choose_file)
            if (canReceive) {
                // 直接受け取る方が主。ファイルは脇役のボタンにする。
                SecondaryButton(label, icon = Icons.Outlined.FileOpen, enabled = reading == null, onClick = choose)
            } else {
                PrimaryButton(label, icon = Icons.Outlined.FileOpen, enabled = reading == null, loading = fileReading, onClick = choose)
            }
            Text(stringResource(R.string.import_formats), Modifier.fillMaxWidth(), color = p.faint, style = Type.foot, textAlign = TextAlign.Center)
        }
    }
}

/** 「ほかのアプリから直接受け取る」の大きな行（移行の方法の主）。 */
@Composable
private fun DirectOption(receiving: Boolean, enabled: Boolean, onClick: () -> Unit) {
    val p = LocalPalette.current
    val shape = RoundedCornerShape(16.dp)
    Row(
        Modifier.fillMaxWidth().clip(shape).background(p.brandSoft).border(1.5.dp, p.brand.copy(alpha = 0.55f), shape)
            .clickable(enabled = enabled, role = Role.Button, onClick = onClick)
            .heightIn(min = 72.dp).padding(horizontal = 14.dp, vertical = 12.dp)
            .alpha(if (enabled || receiving) 1f else 0.5f),
        verticalAlignment = Alignment.CenterVertically,
    ) {
        FactIcon(Icons.Outlined.SwapHoriz)
        Column(Modifier.weight(1f).padding(horizontal = 12.dp), verticalArrangement = Arrangement.spacedBy(2.dp)) {
            Text(
                stringResource(if (receiving) R.string.import_direct_receiving else R.string.import_direct_title),
                color = p.text, style = Type.sub, fontWeight = FontWeight.SemiBold,
            )
            Text(stringResource(R.string.import_direct_text), color = p.muted, style = Type.foot)
        }
        if (receiving) {
            CircularProgressIndicator(Modifier.size(20.dp), color = p.accent, strokeWidth = 2.dp)
        } else {
            Icon(Icons.AutoMirrored.Outlined.KeyboardArrowRight, null, tint = p.accent, modifier = Modifier.size(22.dp))
        }
    }
}

/** 移行元の 1 行。押すと、書き出しの手順を開く。 */
@Composable
private fun SourceRow(source: ImportSource, open: Boolean, toggle: () -> Unit) {
    val p = LocalPalette.current
    val brand = remember(source.site) { if (source.site.isEmpty()) null else brandIcon(source.site) }
    Column(Modifier.fillMaxWidth()) {
        Row(
            Modifier.fillMaxWidth().heightIn(min = 56.dp)
                .toggleable(open, role = Role.Button, onValueChange = { toggle() })
                .padding(horizontal = 14.dp, vertical = 8.dp),
            verticalAlignment = Alignment.CenterVertically,
        ) {
            ItemMark(source.name, brand, size = 32.dp)
            Text(source.name, Modifier.weight(1f).padding(horizontal = 12.dp), color = p.text, style = Type.sub, fontWeight = FontWeight.SemiBold)
            Icon(if (open) Icons.Outlined.ExpandLess else Icons.Outlined.ExpandMore, null, tint = p.muted, modifier = Modifier.size(22.dp))
        }
        if (open) {
            Text(
                stringResource(source.steps), Modifier.fillMaxWidth().padding(start = 58.dp, end = 16.dp, bottom = 14.dp),
                color = p.muted, style = Type.foot,
            )
        }
    }
}

/** 色付きの枠の中の、アイコンと短い文。 */
@Composable
private fun NoteRow(icon: ImageVector, text: String, tint: Color, bg: Color, line: Color, textColor: Color = LocalPalette.current.text) {
    val shape = RoundedCornerShape(14.dp)
    Row(
        Modifier.fillMaxWidth().clip(shape).background(bg).border(1.dp, line, shape).padding(12.dp),
        horizontalArrangement = Arrangement.spacedBy(10.dp),
    ) {
        Icon(icon, null, tint = tint, modifier = Modifier.padding(top = 1.dp).size(18.dp))
        Text(text, Modifier.weight(1f), color = textColor, style = Type.foot, fontWeight = FontWeight.Medium)
    }
}

@Composable
private fun ErrorRow(text: String) {
    val p = LocalPalette.current
    NoteRow(Icons.Filled.Warning, text, p.danger, p.danger.copy(alpha = 0.1f), p.danger.copy(alpha = 0.35f))
}

/** 取り込むと変わる数（新しい項目・情報を足す項目と、扱いによってはパスワードが違う項目）。 */
private fun changedCount(preview: ImportPreview, choice: ImportChoice): Int =
    (preview.newItems + preview.update + if (choice == ImportChoice.KEEP_CURRENT) 0u else preview.conflict).toInt()

@Composable
private fun PreviewStep(
    flow: ImportFlow, preview: ImportPreview, shared: SharedModel,
    choose: (toShared: Boolean) -> Unit, chooseAnother: () -> Unit, commit: () -> Unit,
) {
    val p = LocalPalette.current
    val total = preview.total.toInt()
    val count = changedCount(preview, flow.conflicts)
    val more = total - preview.samples.size
    // パソコンと共有の Vault があるときだけ、取り込み先を選べる。
    val sharedReady = shared.stage == SharedStage.Ready
    Column(Modifier.fillMaxSize()) {
        LazyColumn(Modifier.weight(1f), contentPadding = PaddingValues(start = 20.dp, end = 20.dp, top = 4.dp, bottom = 16.dp)) {
            item(key = "head") {
                Column(verticalArrangement = Arrangement.spacedBy(16.dp)) {
                    Column(verticalArrangement = Arrangement.spacedBy(6.dp)) {
                        Text(
                            pluralStringResource(
                                if (preview.direct) R.plurals.import_received_title else R.plurals.import_read_title,
                                total, preview.source.ifEmpty { flow.fromApp ?: "" }, total,
                            ),
                            Modifier.semantics { heading() }, color = p.text, style = Type.title,
                        )
                        if (preview.direct) {
                            val app = flow.fromApp
                            Text(
                                if (app != null) stringResource(R.string.import_direct_from_app, app) else stringResource(R.string.import_direct_from_os),
                                color = p.muted, style = Type.foot,
                            )
                        }
                    }
                    MergeStats(preview, flow.toShared)
                    if (preview.skipped > 0u || preview.merged > 0u) {
                        Column(verticalArrangement = Arrangement.spacedBy(8.dp)) {
                            if (preview.skipped > 0u) Bullet(pluralStringResource(R.plurals.import_skipped, preview.skipped.toInt(), preview.skipped.toInt()))
                            if (preview.merged > 0u) {
                                val merged = if (preview.direct) R.plurals.import_merged_direct else R.plurals.import_merged
                                Bullet(pluralStringResource(merged, preview.merged.toInt(), preview.merged.toInt()))
                            }
                        }
                    }
                    if (sharedReady) {
                        Column(verticalArrangement = Arrangement.spacedBy(8.dp)) {
                            SectionLabel(stringResource(R.string.import_destination))
                            CardBox(spacing = 0.dp, padding = 0.dp) {
                                DestinationRow(
                                    Icons.Outlined.PhoneAndroid, stringResource(R.string.import_dest_phone), stringResource(R.string.import_dest_phone_text),
                                    selected = !flow.toShared, enabled = !flow.working,
                                ) { choose(false) }
                                CardLine()
                                DestinationRow(
                                    Icons.Outlined.Laptop, stringResource(R.string.import_dest_shared),
                                    stringResource(if (shared.unlocked) R.string.import_dest_shared_text else R.string.import_dest_shared_locked),
                                    selected = flow.toShared, enabled = !flow.working && shared.unlocked,
                                ) { choose(true) }
                            }
                        }
                    }
                    if (preview.passkeysUnsupported && preview.passkeys > 0u) {
                        NoteRow(
                            Icons.Outlined.Key,
                            pluralStringResource(R.plurals.import_passkeys_unsupported, preview.passkeys.toInt(), preview.passkeys.toInt()),
                            p.warn, p.warn.copy(alpha = 0.12f), p.warn.copy(alpha = 0.25f), textColor = p.warn,
                        )
                    }
                    if (preview.conflict > 0u) ConflictChoice(flow, preview.conflict.toInt(), passkeys = preview.passkeys > 0u && !preview.passkeysUnsupported)
                    Spacer(Modifier.height(0.dp))
                }
            }
            items(preview.samples.withIndex().toList(), key = { "s" + it.index }) { (_, sample) ->
                SampleRow(sample, flow.toShared, flow.conflicts, passkeyStored = !preview.passkeysUnsupported)
            }
            if (more > 0) {
                item(key = "more") {
                    Text(
                        pluralStringResource(R.plurals.import_more, more, more), Modifier.fillMaxWidth().padding(vertical = 12.dp),
                        color = p.faint, style = Type.foot, textAlign = TextAlign.Center,
                    )
                }
            }
        }
        Column(Modifier.background(p.bg).padding(horizontal = 20.dp).padding(top = 10.dp, bottom = 12.dp), verticalArrangement = Arrangement.spacedBy(6.dp)) {
            flow.error?.let { ErrorRow(it) }
            PrimaryButton(
                if (count > 0) pluralStringResource(R.plurals.import_commit, count, count) else stringResource(R.string.import_nothing),
                enabled = count > 0 && !flow.working, loading = flow.working, onClick = commit,
            )
            LinkButton(
                stringResource(if (preview.direct) R.string.import_start_over else R.string.import_choose_another),
                Modifier.fillMaxWidth(), enabled = !flow.working, onClick = chooseAnother,
            )
        }
    }
}

/** 取り込み先の今の項目と比べた数（0 の箱は出さない。新しい項目だけは常に出す）と、パスキー・2FA の数。 */
@Composable
private fun MergeStats(preview: ImportPreview, toShared: Boolean) {
    val p = LocalPalette.current
    class S(val value: Int, val label: String, val color: Color)
    val stats = listOfNotNull(
        S(preview.newItems.toInt(), stringResource(R.string.import_stat_new), p.accent),
        S(preview.update.toInt(), stringResource(R.string.import_stat_update), p.accent).takeIf { it.value > 0 },
        S(preview.same.toInt(), stringResource(R.string.import_stat_same), p.muted).takeIf { it.value > 0 },
        S(
            preview.conflict.toInt(),
            stringResource(if (toShared) R.string.import_stat_conflict_shared else R.string.import_stat_conflict), p.warn,
        ).takeIf { it.value > 0 },
    )
    Column(verticalArrangement = Arrangement.spacedBy(10.dp)) {
        // 3 つ以上なら 2 列に並べる（狭い画面で見出しが折れないように）。同じ段の箱は高さをそろえる。
        stats.chunked(2).forEach { row ->
            Row(Modifier.fillMaxWidth().height(IntrinsicSize.Min), horizontalArrangement = Arrangement.spacedBy(10.dp)) {
                row.forEach { Stat(it.value, it.label, it.color, Modifier.weight(1f).fillMaxHeight()) }
            }
        }
        // 取り込み先がパスキーを保存できないときは、数ではなく注意（PreviewStep）で知らせる。
        val passkeys = if (preview.passkeysUnsupported) 0 else preview.passkeys.toInt()
        val totp = preview.withTotp.toInt()
        if (passkeys > 0 || totp > 0) {
            Row(horizontalArrangement = Arrangement.spacedBy(8.dp)) {
                if (passkeys > 0) CountChip(Icons.Outlined.Key, pluralStringResource(R.plurals.import_passkeys, passkeys, passkeys))
                if (totp > 0) CountChip(Icons.Outlined.Pin, pluralStringResource(R.plurals.import_totp, totp, totp))
            }
        }
    }
}

/** パスキー・2FA の数の小さな札。 */
@Composable
private fun CountChip(icon: ImageVector, text: String) {
    val p = LocalPalette.current
    val shape = RoundedCornerShape(10.dp)
    Row(
        Modifier.clip(shape).background(p.surface).border(1.dp, p.line, shape).padding(horizontal = 11.dp, vertical = 7.dp)
            .semantics(mergeDescendants = true) { },
        verticalAlignment = Alignment.CenterVertically,
    ) {
        Icon(icon, null, tint = p.accent, modifier = Modifier.size(15.dp))
        Text(text, Modifier.padding(start = 6.dp), color = p.muted, style = Type.foot, fontWeight = FontWeight.SemiBold, maxLines = 1)
    }
}

/** パスワードが違う（共有の Vault では、サイトとユーザー名が同じ）項目の扱い。既定は両方残す。 */
@Composable
private fun ConflictChoice(flow: ImportFlow, conflicts: Int, passkeys: Boolean) {
    val haptics = rememberHaptics()
    val label = if (flow.toShared) R.plurals.import_conflict_label_shared else R.plurals.import_conflict_label
    Column(verticalArrangement = Arrangement.spacedBy(8.dp)) {
        SectionLabel(pluralStringResource(label, conflicts, conflicts))
        CardBox(spacing = 0.dp, padding = 0.dp) {
            listOf(
                Triple(ImportChoice.KEEP_BOTH, R.string.import_choice_both, R.string.import_choice_both_text),
                Triple(ImportChoice.USE_IMPORTED, R.string.import_choice_imported, R.string.import_choice_imported_text),
                // パスキーを含むときだけ、今のままにしてもパスキーは足すことを書く。
                Triple(
                    ImportChoice.KEEP_CURRENT, R.string.import_choice_current,
                    if (passkeys) R.string.import_choice_current_passkeys_text else R.string.import_choice_current_text,
                ),
            ).forEachIndexed { index, (choice, title, text) ->
                if (index > 0) CardLine()
                DestinationRow(
                    null, stringResource(title), stringResource(text), selected = flow.conflicts == choice, enabled = !flow.working,
                ) {
                    if (flow.conflicts != choice) haptics.tick()
                    flow.conflicts = choice
                }
            }
        }
    }
}

/** 数の小さな箱（新しい項目・情報を足す・変わらない・パスワードが違う）。 */
@Composable
private fun Stat(value: Int, label: String, color: Color, modifier: Modifier = Modifier) {
    val p = LocalPalette.current
    val shape = RoundedCornerShape(14.dp)
    Column(
        modifier.clip(shape).background(p.surface).border(1.dp, p.line, shape).padding(horizontal = 10.dp, vertical = 12.dp)
            .semantics(mergeDescendants = true) { },
        horizontalAlignment = Alignment.CenterHorizontally, verticalArrangement = Arrangement.spacedBy(2.dp),
    ) {
        Text(value.toString(), color = color, fontSize = 24.sp, lineHeight = 30.sp, fontWeight = FontWeight.Bold, maxLines = 1)
        Text(label, color = p.muted, style = Type.foot, textAlign = TextAlign.Center, maxLines = 2, overflow = TextOverflow.Ellipsis)
    }
}

/** 選択肢の 1 行（どれか 1 つを選ぶ）。取り込み先と、パスワードが違う項目の扱いに使う。 */
@Composable
private fun DestinationRow(icon: ImageVector?, title: String, text: String, selected: Boolean, enabled: Boolean, onClick: () -> Unit) {
    val p = LocalPalette.current
    Row(
        Modifier.fillMaxWidth().heightIn(min = 60.dp)
            .selectable(selected, enabled = enabled, role = Role.RadioButton, onClick = onClick)
            .padding(horizontal = 14.dp, vertical = 10.dp)
            .alpha(if (enabled || selected) 1f else 0.5f),
        verticalAlignment = Alignment.CenterVertically,
    ) {
        if (icon != null) FactIcon(icon)
        Column(
            Modifier.weight(1f).padding(start = if (icon != null) 12.dp else 2.dp, end = 12.dp),
            verticalArrangement = Arrangement.spacedBy(1.dp),
        ) {
            Text(title, color = p.text, style = Type.sub, fontWeight = FontWeight.SemiBold)
            Text(text, color = p.muted, style = Type.foot)
        }
        // 選んでいる行には、緑の丸に印。
        Box(
            Modifier.size(22.dp).clip(CircleShape)
                .background(if (selected) p.brand else Color.Transparent)
                .border(1.5.dp, if (selected) p.brand else p.muted.copy(alpha = 0.6f), CircleShape)
                .clearAndSetSemantics { },
            contentAlignment = Alignment.Center,
        ) {
            if (selected) Icon(Icons.Filled.Check, null, tint = p.onBrand, modifier = Modifier.size(15.dp))
        }
    }
}

/**
 * 読んだ項目の 1 行。今の項目と比べた結果を札で出す（新しい項目には札を付けない）。
 * 取り込んでも何も変わらない行（変わらない・今のままにするパスワード違い）は薄くする。
 */
@Composable
private fun SampleRow(sample: ImportSample, toShared: Boolean, choice: ImportChoice, passkeyStored: Boolean) {
    val p = LocalPalette.current
    val brand = remember(sample.host) { if (sample.host.isEmpty()) null else brandIcon(sample.host) }
    val sub = when {
        sample.username.isNotEmpty() && sample.host.isNotEmpty() -> "${sample.username} · ${sample.host}"
        sample.username.isNotEmpty() -> sample.username
        sample.host.isNotEmpty() -> sample.host
        else -> stringResource(R.string.import_note)
    }
    val dim = sample.status == ImportStatus.SAME ||
        (sample.status == ImportStatus.CONFLICT && choice == ImportChoice.KEEP_CURRENT && !(sample.passkey && passkeyStored))
    Row(
        Modifier.fillMaxWidth().heightIn(min = 60.dp).semantics(mergeDescendants = true) { }.padding(vertical = 8.dp).alpha(if (dim) 0.45f else 1f),
        verticalAlignment = Alignment.CenterVertically,
    ) {
        ItemMark(sample.title, brand, size = 36.dp)
        Column(Modifier.weight(1f).padding(start = 12.dp, end = 8.dp), verticalArrangement = Arrangement.spacedBy(1.dp)) {
            Row(verticalAlignment = Alignment.CenterVertically, horizontalArrangement = Arrangement.spacedBy(6.dp)) {
                Text(
                    sample.title, Modifier.weight(1f, fill = false), color = p.text, style = Type.sub, fontWeight = FontWeight.SemiBold,
                    maxLines = 1, overflow = TextOverflow.Ellipsis,
                )
                // 取り込み先がパスキーを保存できないときは、札を出さない（上の注意で知らせる）。
                if (sample.passkey && passkeyStored) MiniTag(stringResource(R.string.tag_passkey))
            }
            Text(sub, color = Color(0xFF74838A), style = Type.foot, maxLines = 1, overflow = TextOverflow.Ellipsis)
        }
        when (sample.status) {
            ImportStatus.NEW -> Unit
            ImportStatus.UPDATE -> Pill(stringResource(R.string.import_pill_update), p.accent)
            ImportStatus.SAME -> Pill(stringResource(R.string.import_pill_same), p.muted)
            ImportStatus.CONFLICT -> Pill(stringResource(if (toShared) R.string.import_pill_conflict_shared else R.string.import_pill_conflict), p.warn)
        }
    }
}

/** 行の右の丸い札。 */
@Composable
private fun Pill(text: String, color: Color) {
    val shape = RoundedCornerShape(999.dp)
    Text(
        text,
        Modifier.clip(shape).background(color.copy(alpha = 0.1f)).border(1.dp, color.copy(alpha = 0.3f), shape)
            .padding(horizontal = 10.dp, vertical = 4.dp),
        color = color, fontSize = 12.sp, lineHeight = 16.sp, fontWeight = FontWeight.SemiBold, maxLines = 1,
    )
}

@Composable
private fun DoneStep(count: Int, direct: Boolean, close: () -> Unit) {
    val p = LocalPalette.current
    Column(Modifier.fillMaxSize()) {
        Column(
            Modifier.weight(1f).verticalScroll(rememberScrollState()).padding(horizontal = 20.dp).padding(top = 40.dp, bottom = 16.dp),
            horizontalAlignment = Alignment.CenterHorizontally, verticalArrangement = Arrangement.spacedBy(16.dp),
        ) {
            GlowRing(96.dp) { Icon(Icons.Filled.Check, null, tint = p.accent, modifier = Modifier.size(42.dp)) }
            Text(
                pluralStringResource(R.plurals.import_done, count, count), Modifier.padding(top = 32.dp).semantics { heading() },
                color = p.text, style = Type.title, textAlign = TextAlign.Center,
            )
            // 直接受け取ったときはファイルがないので、ファイルを消す案内は出さない。
            NoteRow(
                Icons.Filled.Warning, stringResource(if (direct) R.string.import_done_direct_warning else R.string.import_done_warning),
                p.warn, p.warn.copy(alpha = 0.12f), p.warn.copy(alpha = 0.25f), textColor = p.warn,
            )
        }
        Box(Modifier.padding(horizontal = 20.dp).padding(top = 8.dp, bottom = 16.dp)) {
            PrimaryButton(stringResource(R.string.import_go_to_items), onClick = close)
        }
    }
}

/** 移行の入り口の、文字だけのボタン（空の一覧に出す）。 */
@Composable
internal fun ImportLink(modifier: Modifier = Modifier, onClick: () -> Unit) {
    LinkButton(stringResource(R.string.import_entry), modifier, color = LocalPalette.current.accent, onClick = onClick)
}

/** 見本用の、読んだ結果（コアは呼ばない）。 */
internal fun previewImport(context: Context, shared: Boolean = false, direct: Boolean = false): ImportPreview {
    fun s(title: String, user: String, host: String, status: ImportStatus = ImportStatus.NEW, passkey: Boolean = false) =
        ImportSample(title, user, host, status, passkey)
    val samples = listOf(
        s("GitHub", "octo-dev", "github.com", ImportStatus.UPDATE, passkey = true),
        s("Amazon", "octo.dev@gmail.com", "amazon.co.jp"),
        s("Slack", "octo@example.com", "example.slack.com", ImportStatus.CONFLICT),
        s("Netflix", "octo.dev@gmail.com", "netflix.com"),
        s("Google", "octo.dev@gmail.com", "accounts.google.com", ImportStatus.SAME),
        s(context.getString(R.string.preview_item_library), "A-1029384", "library.example.jp"),
        s(context.getString(R.string.preview_item_portal), "taro.yamada@example-company.co.jp", "portal.example-company.co.jp"),
        s("Wi-Fi", "", ""),
    )
    return when {
        // パソコンと共有の Vault へ: パスキーは保存できない。
        shared -> ImportPreview("1Password", false, 132u, 125u, 0u, 4u, 3u, 4u, 18u, true, 1u, 0u, samples)
        direct -> ImportPreview("Example Passwords", true, 132u, 126u, 2u, 3u, 1u, 4u, 18u, false, 0u, 2u, samples)
        else -> ImportPreview("1Password", false, 132u, 126u, 2u, 3u, 1u, 4u, 18u, false, 1u, 0u, samples)
    }
}
