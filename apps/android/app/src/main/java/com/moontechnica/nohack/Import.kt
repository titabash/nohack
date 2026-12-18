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
import androidx.compose.foundation.layout.PaddingValues
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.Spacer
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
import androidx.compose.material.icons.filled.Check
import androidx.compose.material.icons.filled.Warning
import androidx.compose.material.icons.outlined.ExpandLess
import androidx.compose.material.icons.outlined.ExpandMore
import androidx.compose.material.icons.outlined.FileOpen
import androidx.compose.material.icons.outlined.Laptop
import androidx.compose.material.icons.outlined.PhoneAndroid
import androidx.compose.material.icons.outlined.Shield
import androidx.compose.material3.Icon
import androidx.compose.material3.Switch
import androidx.compose.material3.SwitchDefaults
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
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.launch
import kotlinx.coroutines.withContext
import uniffi.mobile_core.ImportPreview
import uniffi.mobile_core.Item
import uniffi.mobile_core.MobileException
import uniffi.mobile_core.brandIcon
import uniffi.mobile_core.importPreview
import java.io.InputStream

/** 移行の段階。 */
sealed interface ImportStep {
    data object Pick : ImportStep
    data object Reading : ImportStep
    data class Preview(val preview: ImportPreview) : ImportStep
    data class Done(val count: Int) : ImportStep
}

/**
 * ほかのパスワードマネージャーからの移行の途中の状態。AppModel が持つ（画面の回転でも消えない）。
 * ファイルの中身はここに持たない。持つのは、選んだファイルの場所（Uri）だけ。
 * 読んだ項目はコアのメモリーにだけあり、取り込むか取りやめるまで残る。
 */
class ImportFlow {
    var step by mutableStateOf<ImportStep>(ImportStep.Pick)

    /** 選んだファイル。取り込み先を変えたときに、読み直すのに使う。 */
    var uri: Uri? = null

    /** 取り込み先がパソコンと共有の Vault か。既定はこの端末。 */
    var toShared by mutableStateOf(false)
    var includeDuplicates by mutableStateOf(false)

    /** 手順を開いている移行元（一覧の番号）。 */
    var expanded by mutableStateOf<Int?>(null)

    /** 読み直し・取り込みの最中。 */
    var working by mutableStateOf(false)
    var error by mutableStateOf<String?>(null)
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

/**
 * 選んだファイルを読み、取り込み先の今の項目（`existing`）と比べた結果を返す（画面は止めない）。
 * ファイルはアプリの保存場所に写さず、中身はログにも出さない。
 */
private suspend fun readPreview(context: Context, uri: Uri, existing: List<Item>): Result<ImportPreview> = withContext(Dispatchers.IO) {
    try {
        val data = context.contentResolver.openInputStream(uri)?.use(::readLimited)
            ?: return@withContext Result.failure(Exception(context.getString(R.string.import_read_failed)))
        try {
            Result.success(importPreview(data, existing))
        } finally {
            data.fill(0)
        }
    } catch (e: MobileException.Failed) {
        Result.failure(Exception(e.detail))
    } catch (e: TooLarge) {
        Result.failure(Exception(context.getString(R.string.import_too_large)))
    } catch (e: Exception) {
        Result.failure(Exception(context.getString(R.string.import_read_failed)))
    }
}

/** 取り込み先の今の項目（重なりの判定に使う）。 */
private fun existingFor(flow: ImportFlow, model: AppModel, shared: SharedModel): List<Item> = if (flow.toShared) shared.items else model.items

@Composable
fun ImportScreen(model: AppModel, shared: SharedModel, flow: ImportFlow) {
    val context = LocalContext.current
    val scope = rememberCoroutineScope()

    fun load(uri: Uri) {
        flow.uri = uri
        flow.error = null
        flow.working = true
        val previous = flow.step
        if (previous !is ImportStep.Preview) flow.step = ImportStep.Reading
        scope.launch {
            val result = readPreview(context, uri, existingFor(flow, model, shared))
            // 読んでいる間に閉じられたら、読んだ分を捨てる。
            if (model.importFlow !== flow) {
                importCancelQuietly()
                return@launch
            }
            flow.working = false
            result.onSuccess {
                flow.includeDuplicates = false
                flow.step = ImportStep.Preview(it)
            }.onFailure {
                flow.error = it.message
                flow.step = if (previous is ImportStep.Preview) previous else ImportStep.Pick
            }
        }
    }

    val readFailed = stringResource(R.string.import_read_failed)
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

    fun back() {
        when (flow.step) {
            is ImportStep.Preview -> {
                // 読んだ項目を捨てて、ファイルを選ぶところへ戻る。
                importCancelQuietly()
                flow.step = ImportStep.Pick
                flow.error = null
            }
            else -> model.endImport()
        }
    }
    BackHandler(enabled = !flow.working || flow.step == ImportStep.Reading, onBack = ::back)

    Column(Modifier.fillMaxSize().topGlow(300.dp, 0.5f).safeDrawingPadding()) {
        TopBar(
            stringResource(R.string.import_bar_title),
            leading = { BarButton(Icons.AutoMirrored.Outlined.ArrowBack, stringResource(R.string.back), onClick = ::back) },
        )
        when (val step = flow.step) {
            ImportStep.Pick, ImportStep.Reading -> PickStep(flow, reading = step == ImportStep.Reading, choose = ::choose)
            is ImportStep.Preview -> PreviewStep(
                flow, step.preview, shared,
                choose = { toShared ->
                    if (toShared != flow.toShared && !flow.working) {
                        flow.toShared = toShared
                        flow.uri?.let(::load)
                    }
                },
                chooseAnother = {
                    importCancelQuietly()
                    flow.step = ImportStep.Pick
                    choose()
                },
                commit = {
                    flow.error = null
                    flow.working = true
                    scope.launch {
                        val include = flow.includeDuplicates
                        val count = if (flow.toShared) {
                            shared.importCommit(include).onFailure { flow.error = shared.describe(it) }.getOrNull()
                        } else {
                            model.importCommit(include)
                        }
                        flow.working = false
                        if (count != null) {
                            flow.step = ImportStep.Done(count.toInt())
                        } else if (flow.error == null && !flow.toShared) {
                            // この端末の Vault の失敗は、画面の下の知らせ（model.error）に出る。
                            flow.error = model.error?.also { model.error = null }
                        }
                    }
                },
            )
            is ImportStep.Done -> DoneStep(step.count) { model.endImport() }
        }
    }
}

/** 取りやめ（読んだ項目を捨てる）。失敗しても画面には出さない。 */
internal fun importCancelQuietly() {
    runCatching { uniffi.mobile_core.importCancel() }
}

@Composable
private fun PickStep(flow: ImportFlow, reading: Boolean, choose: () -> Unit) {
    val p = LocalPalette.current
    val sources = importSources()
    Column(Modifier.fillMaxSize()) {
        Column(
            Modifier.weight(1f).verticalScroll(rememberScrollState()).padding(horizontal = 20.dp).padding(top = 4.dp, bottom = 16.dp),
            verticalArrangement = Arrangement.spacedBy(16.dp),
        ) {
            Text(stringResource(R.string.import_title), Modifier.semantics { heading() }, color = p.text, style = Type.title)
            Text(stringResource(R.string.import_text), color = p.muted, style = Type.sub)
            NoteRow(Icons.Outlined.Shield, stringResource(R.string.import_on_device), p.accent, p.brandSoft, p.brandLine)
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
            PrimaryButton(
                stringResource(if (reading) R.string.import_reading else R.string.import_choose_file),
                icon = Icons.Outlined.FileOpen, enabled = !reading, loading = reading, onClick = choose,
            )
            Text(stringResource(R.string.import_formats), Modifier.fillMaxWidth(), color = p.faint, style = Type.foot, textAlign = TextAlign.Center)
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

@Composable
private fun PreviewStep(
    flow: ImportFlow, preview: ImportPreview, shared: SharedModel,
    choose: (toShared: Boolean) -> Unit, chooseAnother: () -> Unit, commit: () -> Unit,
) {
    val p = LocalPalette.current
    val total = preview.total.toInt()
    val duplicates = preview.duplicates.toInt()
    val newCount = total - duplicates
    val count = if (flow.includeDuplicates) total else newCount
    val more = total - preview.samples.size
    val haptics = rememberHaptics()
    // パソコンと共有の Vault があるときだけ、取り込み先を選べる。
    val sharedReady = shared.stage == SharedStage.Ready
    Column(Modifier.fillMaxSize()) {
        LazyColumn(Modifier.weight(1f), contentPadding = PaddingValues(start = 20.dp, end = 20.dp, top = 4.dp, bottom = 16.dp)) {
            item(key = "head") {
                Column(verticalArrangement = Arrangement.spacedBy(16.dp)) {
                    Text(
                        pluralStringResource(R.plurals.import_read_title, total, preview.source, total),
                        Modifier.semantics { heading() }, color = p.text, style = Type.title,
                    )
                    Row(Modifier.fillMaxWidth(), horizontalArrangement = Arrangement.spacedBy(10.dp)) {
                        Stat(newCount, stringResource(R.string.import_stat_new), p.accent, Modifier.weight(1f))
                        Stat(duplicates, stringResource(R.string.import_stat_existing), p.text, Modifier.weight(1f))
                        Stat(preview.withTotp.toInt(), stringResource(R.string.import_stat_totp), p.text, Modifier.weight(1f))
                    }
                    if (preview.skipped > 0u || preview.merged > 0u) {
                        Column(verticalArrangement = Arrangement.spacedBy(8.dp)) {
                            if (preview.skipped > 0u) Bullet(pluralStringResource(R.plurals.import_skipped, preview.skipped.toInt(), preview.skipped.toInt()))
                            if (preview.merged > 0u) Bullet(pluralStringResource(R.plurals.import_merged, preview.merged.toInt(), preview.merged.toInt()))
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
                    if (duplicates > 0) {
                        Row(
                            Modifier.fillMaxWidth().clip(RoundedCornerShape(12.dp))
                                .toggleable(flow.includeDuplicates, enabled = !flow.working, role = Role.Switch) { haptics.tick(); flow.includeDuplicates = it }
                                .padding(vertical = 4.dp),
                            verticalAlignment = Alignment.CenterVertically,
                        ) {
                            Text(stringResource(R.string.import_include_duplicates), Modifier.weight(1f).padding(end = 12.dp), color = p.text, style = Type.sub)
                            Switch(
                                flow.includeDuplicates, null,
                                colors = SwitchDefaults.colors(
                                    checkedTrackColor = p.accent, checkedThumbColor = p.onBrand, checkedBorderColor = p.brand,
                                    uncheckedTrackColor = p.fill, uncheckedThumbColor = p.muted, uncheckedBorderColor = p.line,
                                ),
                            )
                        }
                    }
                    Spacer(Modifier.height(0.dp))
                }
            }
            items(preview.samples.withIndex().toList(), key = { "s" + it.index }) { (_, sample) ->
                SampleRow(sample.title, sample.username, sample.host, sample.duplicate, dim = sample.duplicate && !flow.includeDuplicates)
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
                pluralStringResource(R.plurals.import_commit, count, count),
                enabled = count > 0 && !flow.working, loading = flow.working, onClick = commit,
            )
            LinkButton(stringResource(R.string.import_choose_another), Modifier.fillMaxWidth(), enabled = !flow.working, onClick = chooseAnother)
        }
    }
}

/** 数の小さな箱（新しい項目・すでにある・2FA つき）。 */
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

/** 取り込み先の 1 行（どちらか 1 つを選ぶ）。 */
@Composable
private fun DestinationRow(icon: ImageVector, title: String, text: String, selected: Boolean, enabled: Boolean, onClick: () -> Unit) {
    val p = LocalPalette.current
    Row(
        Modifier.fillMaxWidth().heightIn(min = 60.dp)
            .selectable(selected, enabled = enabled, role = Role.RadioButton, onClick = onClick)
            .padding(horizontal = 14.dp, vertical = 10.dp)
            .alpha(if (enabled || selected) 1f else 0.5f),
        verticalAlignment = Alignment.CenterVertically,
    ) {
        FactIcon(icon)
        Column(Modifier.weight(1f).padding(horizontal = 12.dp), verticalArrangement = Arrangement.spacedBy(1.dp)) {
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

/** 読んだ項目の 1 行。すでにある項目は札を付け、取り込まないときは薄くする。 */
@Composable
private fun SampleRow(title: String, username: String, host: String, duplicate: Boolean, dim: Boolean) {
    val p = LocalPalette.current
    val brand = remember(host) { if (host.isEmpty()) null else brandIcon(host) }
    val sub = when {
        username.isNotEmpty() && host.isNotEmpty() -> "$username · $host"
        username.isNotEmpty() -> username
        host.isNotEmpty() -> host
        else -> stringResource(R.string.import_note)
    }
    Row(
        Modifier.fillMaxWidth().heightIn(min = 60.dp).semantics(mergeDescendants = true) { }.padding(vertical = 8.dp).alpha(if (dim) 0.45f else 1f),
        verticalAlignment = Alignment.CenterVertically,
    ) {
        ItemMark(title, brand, size = 36.dp)
        Column(Modifier.weight(1f).padding(start = 12.dp, end = 8.dp), verticalArrangement = Arrangement.spacedBy(1.dp)) {
            Text(title, color = p.text, style = Type.sub, fontWeight = FontWeight.SemiBold, maxLines = 1, overflow = TextOverflow.Ellipsis)
            Text(sub, color = Color(0xFF74838A), style = Type.foot, maxLines = 1, overflow = TextOverflow.Ellipsis)
        }
        if (duplicate) {
            Text(
                stringResource(R.string.import_exists),
                Modifier.clip(RoundedCornerShape(999.dp)).background(p.fill).border(1.dp, p.line, RoundedCornerShape(999.dp))
                    .padding(horizontal = 10.dp, vertical = 4.dp),
                color = p.muted, fontSize = 12.sp, lineHeight = 16.sp, fontWeight = FontWeight.SemiBold, maxLines = 1,
            )
        }
    }
}

@Composable
private fun DoneStep(count: Int, close: () -> Unit) {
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
            NoteRow(Icons.Filled.Warning, stringResource(R.string.import_done_warning), p.warn, p.warn.copy(alpha = 0.12f), p.warn.copy(alpha = 0.25f), textColor = p.warn)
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
internal fun previewImport(context: Context): ImportPreview {
    fun s(title: String, user: String, host: String, dup: Boolean = false) = uniffi.mobile_core.ImportSample(title, user, host, dup)
    val samples = listOf(
        s("GitHub", "octo-dev", "github.com", dup = true),
        s("Amazon", "octo.dev@gmail.com", "amazon.co.jp"),
        s("Slack", "octo@example.com", "example.slack.com"),
        s("Netflix", "octo.dev@gmail.com", "netflix.com"),
        s("Google", "octo.dev@gmail.com", "accounts.google.com", dup = true),
        s(context.getString(R.string.preview_item_library), "A-1029384", "library.example.jp"),
        s(context.getString(R.string.preview_item_portal), "taro.yamada@example-company.co.jp", "portal.example-company.co.jp"),
        s("Wi-Fi", "", ""),
    )
    return ImportPreview("1Password", 132u, 2u, 3u, 1u, 18u, samples)
}
