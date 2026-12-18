package com.moontechnica.nohack

import android.annotation.SuppressLint
import android.app.PendingIntent
import android.app.slice.Slice
import android.content.Context
import android.content.Intent
import android.graphics.drawable.Icon
import android.os.CancellationSignal
import android.service.autofill.AutofillService
import android.service.autofill.Dataset
import android.service.autofill.FillCallback
import android.service.autofill.FillRequest
import android.service.autofill.FillResponse
import android.service.autofill.InlinePresentation
import android.service.autofill.SaveCallback
import android.service.autofill.SaveRequest
import android.widget.RemoteViews
import android.widget.inline.InlinePresentationSpec
import androidx.autofill.inline.UiVersions
import androidx.autofill.inline.v1.InlineSuggestionUi
import uniffi.mobile_core.MobileVault

/**
 * 他のアプリやブラウザの入力欄に、ログイン情報を入れる。
 * ここでは Vault を開かない。「NoHack で入力」を出すだけで、本人確認と項目の選択は AutofillActivity で行う。
 */
class NoHackAutofillService : AutofillService() {
    override fun onFillRequest(request: FillRequest, cancel: CancellationSignal, callback: FillCallback) {
        syncCoreLanguage(this)
        val structure = request.fillContexts.lastOrNull()?.structure
        val fields = structure?.let { findLoginFields(it) }
        // 自分の画面と、ログインの欄がない画面には何も出さない。
        if (fields == null || fields.packageName == packageName) return callback.onSuccess(null)
        // Vault がまだ無ければ、入れられるものがない。候補を出さない。
        if (!vaultExists(this)) return callback.onSuccess(null)

        val open = PendingIntent.getActivity(
            this, 0, Intent(this, AutofillActivity::class.java),
            // 画面の構造を OS が書き足して渡すので、書き換えを許す。
            // 作り直さない（CANCEL_CURRENT にすると、先に出した候補が押しても開かなくなる）。
            PendingIntent.FLAG_MUTABLE or PendingIntent.FLAG_UPDATE_CURRENT,
        )
        val inline = request.inlineSuggestionsRequest?.inlinePresentationSpecs?.firstOrNull()?.let { inlineRow(this, it, open) }
        // 候補は 1 件だけ出す。中身は空で、押すと AutofillActivity が開き、そこで選んだ項目がそのまま入力される
        // （応答全体に本人確認を付ける形だと、選んだ項目がすぐには入力されない）。
        val label = row(this, getString(R.string.autofill_label))
        @Suppress("DEPRECATION")
        val dataset = Dataset.Builder().apply {
            for (id in fields.ids) {
                if (inline != null) setValue(id, null, label, inline) else setValue(id, null, label)
            }
            setAuthentication(open.intentSender)
        }.build()
        val response = FillResponse.Builder().addDataset(dataset).build()
        callback.onSuccess(response)
    }

    /** 入力したログイン情報の保存は、まだ扱わない。 */
    override fun onSaveRequest(request: SaveRequest, callback: SaveCallback) = callback.onSuccess()

    companion object {
        /** Vault が作られているか。鍵には触れず、データ置き場を見るだけ（本人確認は出ない）。 */
        fun vaultExists(context: Context): Boolean =
            try {
                MobileVault(dataDir(context.applicationContext as android.app.Application).path).status().exists
            } catch (e: Exception) {
                false
            }

        fun row(context: Context, title: String) =
            RemoteViews(context.packageName, R.layout.autofill_row).apply { setTextViewText(R.id.autofill_title, title) }

        /** キーボードの上に出す候補。対応していないキーボードでは null。 */
        // `Content.getSlice()` は androidx.autofill の InlineSuggestionUi の説明にある使い方。
        // lint は同じライブラリ内向けと誤って判定するので、ここだけ抑える。
        @SuppressLint("RestrictedApi")
        fun inlineRow(context: Context, spec: InlinePresentationSpec, open: PendingIntent): InlinePresentation? {
            if (!UiVersions.getVersions(spec.style).contains(UiVersions.INLINE_UI_VERSION_1)) return null
            val slice: Slice = InlineSuggestionUi.newContentBuilder(open)
                .setTitle(context.getString(R.string.autofill_label))
                .setStartIcon(Icon.createWithResource(context, R.drawable.mark))
                .build().slice
            return InlinePresentation(slice, spec, false)
        }
    }
}
