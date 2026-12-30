package com.moontechnica.nohack

import android.content.Context
import android.graphics.Bitmap
import android.graphics.Canvas
import android.graphics.Paint
import androidx.core.graphics.createBitmap
import uniffi.mobile_core.DecryptRequest
import uniffi.mobile_core.Item
import uniffi.mobile_core.PendingApproval
import uniffi.mobile_core.RecoveryGuardStatus
import uniffi.mobile_core.SyncInvite
import uniffi.mobile_core.SyncBrought
import uniffi.mobile_core.SyncNotice
import uniffi.mobile_core.SyncPasskey
import uniffi.mobile_core.SyncPeer
import uniffi.mobile_core.SyncState
import uniffi.mobile_core.TotpCode
import uniffi.mobile_core.brandIcon

/**
 * 検証用: 相手（パソコン）がいないと出せない画面を、見本のデータで出す。
 * 確認用のビルドで、起動の引数 `nohack_preview` を渡したときだけ呼ばれる。実際のデータには触れない。
 */
internal fun showPreview(context: Context, name: String, model: AppModel, approval: ApprovalModel, shared: SharedModel) {
    if (!BuildConfig.DEBUG) return
    // 見本を出している間は、本人確認を自動で始めない。
    model.preview(model.screen)
    val soon = (System.currentTimeMillis() + 120_000).toULong()
    fun ask(id: String, kind: String, op: String, summary: Int, origin: String, agent: String = "", purpose: String = "") =
        PendingApproval(id, kind, op, context.getString(summary), origin, agent, purpose, soon, "")
    val fill = ask("p1", "use", "fill", R.string.preview_fill_summary, "https://github.com")
    val agent = ask(
        "p2", "use", "agent_fill", R.string.preview_agent_summary, "https://github.com",
        agent = "claude-code", purpose = context.getString(R.string.preview_purpose),
    )
    val admin = ask("p3", "admin", "device.enroll", R.string.preview_admin_summary, "")
    val long = ask(
        "p4", "use", "passkey_get", R.string.preview_long_summary, "https://accounts.very-long-subdomain.example-company.co.jp",
        agent = "claude-code", purpose = context.getString(R.string.preview_purpose_long),
    )
    fun want(id: String, kind: String, title: String, user: String, agentName: String, origin: String, left: Int, purpose: String = "") =
        DecryptRequest(id, "item-$id", title, user, origin, kind, agentName, origin, purpose, left.toULong())
    val purpose = context.getString(R.string.preview_purpose)

    // 見本の項目。ロゴは本物と同じくコアで URL から引く。
    fun item(id: String, title: String, user: String, url: String, totp: Boolean = false, passkey: Boolean = false, icon: ByteArray = ByteArray(0)) =
        Item(id, title, user, url, totp, passkey, brandIcon(url), icon)

    when (name) {
        "list-empty" -> {
            model.preview(Screen.List, emptyList())
            // 共有の区画があると空の案内は出ないので、共有はまだ始めていない状態にする。
            shared.preview(SharedStage.Off)
        }
        "sync", "sync-invite", "sync-check" -> {
            model.preview(Screen.List, previewItems(context))
            val peers = listOf(SyncPeer("a", "MacBook Air", (System.currentTimeMillis() / 1000 - 120).toULong(), "", listOf(SyncBrought("b", "iPhone")), false), SyncPeer("b", "iPhone", null, "MacBook Air", emptyList(), true))
            val invite = if (name == "sync-check") SyncInvite("check", "MacBook Air", "482913") else null
            model.previewSync(SyncState("on", peers, invite, listOf(SyncNotice(true, false, "iPhone", "MacBook Air")), listOf(SyncPasskey("01", "MacBook Air")), false, true, "on", false, true), if (name == "sync") null else "nhs1-" + "0123456789abcdef".repeat(12))
        }
        "join" -> model.preview(Screen.Join)
        "list" -> model.preview(Screen.List, previewItems(context))
        "list-long" -> model.preview(
            Screen.List,
            listOf(
                item("s1", "GitHub", "octo-dev", "https://github.com", totp = true, passkey = true),
                item("s2", context.getString(R.string.preview_item_portal_long), "taro.yamada+engineering@example-company.co.jp", "https://accounts.example-company.co.jp", totp = true),
                item("s3", context.getString(R.string.preview_item_bank), "", ""),
                item("s4", "example.com", "octo-dev@example.com", "https://example.com", passkey = true),
            ),
        )
        // パソコンと共有の項目（解錠済み・施錠中・詳細・失敗）。
        "list-shared" -> {
            model.preview(Screen.List, previewItems(context).take(4))
            shared.preview(SharedStage.Ready, open = true, sample = previewSharedItems(context))
        }
        "list-shared-locked" -> {
            model.preview(Screen.List, previewItems(context).take(4))
            shared.preview(SharedStage.Ready)
        }
        "shared-detail" -> {
            val sample = previewSharedItems(context)
            model.preview(Screen.List, previewItems(context).take(4))
            shared.preview(SharedStage.Ready, open = true, sample = sample)
            shared.previewDetail(sample[0], shownCode = TotpCode("482913", 21uL, 30uL))
        }
        "shared-detail-error" -> {
            val sample = previewSharedItems(context)
            model.preview(Screen.List, previewItems(context).take(4))
            shared.preview(SharedStage.Ready, open = true, sample = sample)
            shared.previewDetail(sample[0], fail = SharedFailure("password:${sample[0].id}", context.getString(R.string.preview_shared_offline)))
        }
        // ほかのパスワードマネージャーからの移行（ファイルは読まない。読んだ結果は見本）。
        "import" -> {
            model.preview(Screen.List, previewItems(context))
            model.previewImport(ImportStep.Pick, expanded = 0)
        }
        "import-preview" -> {
            model.preview(Screen.List, previewItems(context))
            shared.preview(SharedStage.Ready, open = true, sample = previewSharedItems(context))
            model.previewImport(ImportStep.Preview(previewImport(context)))
        }
        "import-preview-shared" -> {
            model.preview(Screen.List, previewItems(context))
            shared.preview(SharedStage.Ready, open = true, sample = previewSharedItems(context))
            model.previewImport(ImportStep.Preview(previewImport(context, shared = true)), toShared = true)
        }
        "import-preview-direct" -> {
            model.preview(Screen.List, previewItems(context))
            model.previewImport(ImportStep.Preview(previewImport(context, direct = true)))
        }
        "import-done-direct" -> {
            model.preview(Screen.List, previewItems(context))
            model.previewImport(ImportStep.Done(4, direct = true))
        }
        "import-preview-phone" -> {
            model.preview(Screen.List, previewItems(context))
            model.previewImport(ImportStep.Preview(previewImport(context)))
        }
        "import-done" -> {
            model.preview(Screen.List, previewItems(context))
            model.previewImport(ImportStep.Done(130))
        }
        "setup" -> model.preview(Screen.Setup)
        "locked" -> model.preview(Screen.Locked)
        "recover" -> model.preview(Screen.Recover)
        "recovery-banner" -> model.preview(Screen.List, previewItems(context), pending = true)
        "loading" -> model.preview(Screen.Loading)
        // 自動の復旧で見つからなかったあとの案内。
        "recover-notfound" -> model.preview(Screen.Recover, notFound = true)
        // パソコンの復旧の備え（預かっている・まだ）と、新しいパソコンへの復旧の各段階。通信はしない。
        "guard-holding" -> {
            approval.preview(PairState.Paired, held = previewGuard(true))
            shared.preview(SharedStage.Off)
        }
        "guard-waiting" -> {
            approval.preview(PairState.Paired, held = previewGuard(false))
            shared.preview(SharedStage.Off)
        }
        "restore-confirm" -> {
            approval.preview(PairState.Paired, restoring = RestoreStage.Confirm("482915"))
            shared.preview(SharedStage.Off)
        }
        "restore-sending" -> {
            approval.preview(PairState.Paired, restoring = RestoreStage.Sending("482915"))
            shared.preview(SharedStage.Off)
        }
        "restore-waiting" -> {
            approval.preview(PairState.Paired, restoring = RestoreStage.WaitingComputer)
            shared.preview(SharedStage.Off)
        }
        "restore-done" -> {
            approval.preview(PairState.Paired, restoring = RestoreStage.Done)
            shared.preview(SharedStage.Off)
        }
        "restore-failed" -> {
            approval.preview(PairState.Unpaired, restoring = RestoreStage.Failed(null))
            shared.preview(SharedStage.Off)
        }
        "approve-unpaired" -> {
            approval.preview(PairState.Unpaired)
            shared.preview(SharedStage.Off)
        }
        "approve-connecting" -> {
            approval.preview(PairState.Unpaired, working = true)
            shared.preview(SharedStage.Off)
        }
        "approve-error" -> {
            approval.preview(PairState.Unpaired, note = context.getString(R.string.pair_expired))
            shared.preview(SharedStage.Off)
        }
        "approve-all" -> {
            approval.preview(PairState.Paired, listOf(fill))
            shared.preview(SharedStage.Ready, listOf(want("d1", "agent_fill", "GitHub", "octo-dev", "claude-code", "https://github.com", 9)), open = true, count = 12)
        }
        "approve-pairing" -> approval.preview(PairState.Pairing("482916"))
        "approve-pairing-resume" -> approval.preview(PairState.Pairing(null))
        "approve-empty" -> approval.preview(PairState.Paired)
        "approve-request" -> approval.preview(PairState.Paired, listOf(fill))
        "approve-agent" -> approval.preview(PairState.Paired, listOf(agent))
        "approve-requests" -> approval.preview(PairState.Paired, listOf(agent, admin, long))
        "shared-code" -> {
            approval.preview(PairState.Paired)
            shared.preview(SharedStage.Code("nhs1-sample-4k7q-x2mw-9d3h-t8zc-6vbn-r5jy"))
        }
        "shared-proposal" -> {
            approval.preview(PairState.Paired)
            shared.preview(SharedStage.Proposal("4f2a-91c3-0b58", 2u))
        }
        "shared-waiting" -> {
            approval.preview(PairState.Paired)
            shared.preview(SharedStage.WaitingKeys)
        }
        "shared-ready" -> {
            approval.preview(PairState.Paired)
            shared.preview(SharedStage.Ready, open = true, count = 12)
        }
        "shared-request" -> {
            approval.preview(PairState.Paired)
            shared.preview(SharedStage.Ready, listOf(want("d1", "agent_fill", "GitHub", "octo-dev", "claude-code", "https://github.com", 48, purpose)), open = true, count = 12)
        }
        "shared-request-locked" -> {
            approval.preview(PairState.Paired)
            shared.preview(SharedStage.Ready, listOf(want("d2", "agent_fill", "", "", "claude-code", "https://github.com", 31, purpose)))
        }
        "shared-requests" -> {
            approval.preview(PairState.Paired)
            shared.preview(
                SharedStage.Ready,
                listOf(
                    want("d3", "passkey_get", context.getString(R.string.preview_item_portal_prod), "taro.yamada+engineering@example-company.co.jp", "claude-code", "https://accounts.very-long-subdomain.example-company.co.jp/login", 55, context.getString(R.string.preview_purpose_long)),
                    want("d4", "", "GitHub", "octo-dev", "", "", 12),
                ),
                open = true, count = 12,
            )
        }
    }
}

/** 見本の項目（一覧と、自動入力の小さな画面で使う）。 */
internal fun previewItems(context: Context): List<Item> {
    fun item(id: String, title: String, user: String, url: String, totp: Boolean = false, passkey: Boolean = false, icon: ByteArray = ByteArray(0)) =
        Item(id, title, user, url, totp, passkey, brandIcon(url), icon)
    return listOf(
        item("s1", "GitHub", "octo-dev", "https://github.com", totp = true, passkey = true),
        item("s2", "Google", "octo.dev@gmail.com", "https://accounts.google.com", totp = true),
        item("s3", "Notion", "octo@example.com", "https://www.notion.so/login"),
        item("s4", "Spotify", "octo-dev", "https://accounts.spotify.com", passkey = true),
        item("s5", "X", "@octo_dev", "https://x.com"),
        item("s6", context.getString(R.string.preview_item_library), "A-1029384", "https://library.example.jp", icon = sampleIcon()),
        item("s7", context.getString(R.string.preview_item_portal), "taro.yamada@example-company.co.jp", "https://portal.example-company.co.jp"),
        item("s8", context.getString(R.string.preview_item_bank), "", ""),
    )
}

/** 見本の、パソコンと共有の項目。 */
internal fun previewSharedItems(context: Context): List<Item> {
    fun item(id: String, title: String, user: String, url: String, totp: Boolean = false, passkey: Boolean = false) =
        Item(id, title, user, url, totp, passkey, brandIcon(url), ByteArray(0))
    return listOf(
        item("c1", "AWS", "octo-admin", "https://signin.aws.amazon.com", totp = true),
        item("c2", "Slack", "octo@example.com", "https://example.slack.com"),
        item("c3", context.getString(R.string.preview_item_wiki), "octo", "https://wiki.example-company.co.jp"),
    )
}

/** 見本用: サイトから取ったアイコンの代わり（64×64 の PNG）。手元で描いたものなので、そのまま出してよい。 */
private fun sampleIcon(): ByteArray {
    val bitmap = createBitmap(64, 64)
    val canvas = Canvas(bitmap)
    val paint = Paint(Paint.ANTI_ALIAS_FLAG)
    paint.color = 0xFFF2A33A.toInt()
    canvas.drawRoundRect(0f, 0f, 64f, 64f, 14f, 14f, paint)
    paint.color = 0xFFFFFFFF.toInt()
    canvas.drawRect(14f, 18f, 30f, 48f, paint)
    canvas.drawRect(34f, 18f, 50f, 48f, paint)
    paint.color = 0xFFF2A33A.toInt()
    canvas.drawRect(31f, 16f, 33f, 50f, paint)
    val out = java.io.ByteArrayOutputStream()
    bitmap.compress(Bitmap.CompressFormat.PNG, 100, out)
    return out.toByteArray()
}

/** 預かっている復旧の備えの見本。 */
private fun previewGuard(holding: Boolean) = RecoveryGuardStatus(
    holding = holding, currentComputer = holding, generation = if (holding) 3uL else 0uL, shares = if (holding) 1u else 0u,
    place = if (holding) "cloud" else "", backup = holding,
    updatedAtMs = if (holding) (System.currentTimeMillis() - 3_600_000L).toULong() else 0uL,
)
