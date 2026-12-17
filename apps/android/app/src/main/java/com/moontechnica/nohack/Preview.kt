package com.moontechnica.nohack

import uniffi.mobile_core.DecryptRequest
import uniffi.mobile_core.Item
import uniffi.mobile_core.PendingApproval
import uniffi.mobile_core.RecoveryInfo

/**
 * 検証用: 相手（パソコン）がいないと出せない画面を、見本のデータで出す。
 * 確認用のビルドで、起動の引数 `nohack_preview` を渡したときだけ呼ばれる。実際のデータには触れない。
 */
internal fun showPreview(name: String, model: AppModel, approval: ApprovalModel, shared: SharedModel) {
    if (!BuildConfig.DEBUG) return
    // 見本を出している間は、本人確認を自動で始めない。
    model.preview(model.screen)
    val soon = (System.currentTimeMillis() + 120_000).toULong()
    fun ask(id: String, kind: String, op: String, summary: String, origin: String) = PendingApproval(id, kind, op, summary, origin, soon)
    val fill = ask("p1", "use", "fill", "https://github.com に GitHub（octo-dev）を入力", "https://github.com")
    val agent = ask(
        "p2", "use", "agent_fill",
        "AI エージェント（claude-code）の依頼: https://github.com に GitHub（octo-dev）でログイン（ユーザー名・パスワード・確認コードを入力）",
        "https://github.com",
    )
    val admin = ask("p3", "admin", "device.enroll", "新しい端末「Pixel 9」を承認する端末として登録", "")
    val long = ask(
        "p4", "use", "passkey_get",
        "https://accounts.very-long-subdomain.example-company.co.jp に Example Company 社内ポータル（taro.yamada+engineering@example-company.co.jp）をパスキーでのログイン",
        "https://accounts.very-long-subdomain.example-company.co.jp",
    )
    fun want(id: String, kind: String, title: String, user: String, agentName: String, origin: String, left: Int) =
        DecryptRequest(id, "item-$id", title, user, origin, kind, agentName, origin, left.toULong())

    when (name) {
        "list-empty" -> model.preview(Screen.List, emptyList())
        "list-long" -> model.preview(
            Screen.List,
            listOf(
                Item("s1", "GitHub", "octo-dev", "https://github.com", true, true),
                Item("s2", "Example Company 社内ポータル（本番環境・東京リージョン）", "taro.yamada+engineering@example-company.co.jp", "https://accounts.example-company.co.jp", true, false),
                Item("s3", "銀行", "", "", false, false),
                Item("s4", "example.com", "octo-dev@example.com", "https://example.com", false, true),
            ),
        )
        "setup" -> model.preview(Screen.Setup)
        "locked" -> model.preview(Screen.Locked)
        "recover" -> model.preview(Screen.Recover)
        "loading" -> model.preview(Screen.Loading)
        "shares" -> model.preview(
            Screen.Shares(
                RecoveryInfo(
                    listOf(
                        "nhr1-sample-7f3k-q9d2-m4xw-8hzt-c6vb-2nrp-5jya-w0eg-kd81-tq7s",
                        "nhr1-sample-b2mx-4wqe-9r7c-h5ty-u8ip-3asd-6fgh-j1kl-z0xc-vb9n",
                        "nhr1-sample-p0oi-u9yt-r8ew-q7as-d6fg-h5jk-l4zx-c3vb-n2mq-w1er",
                    ),
                    emptyList(), "manual",
                ),
            ),
        )
        "approve-unpaired" -> {
            approval.preview(PairState.Unpaired)
            shared.preview(SharedStage.Off)
        }
        "approve-connecting" -> {
            approval.preview(PairState.Unpaired, working = true)
            shared.preview(SharedStage.Off)
        }
        "approve-error" -> {
            approval.preview(PairState.Unpaired, note = "このペアリングは期限切れです。もう一度やり直してください。")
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
            shared.preview(SharedStage.Ready, listOf(want("d1", "agent_fill", "GitHub", "octo-dev", "claude-code", "https://github.com", 48)), open = true, count = 12)
        }
        "shared-request-locked" -> {
            approval.preview(PairState.Paired)
            shared.preview(SharedStage.Ready, listOf(want("d2", "agent_fill", "", "", "claude-code", "https://github.com", 31)))
        }
        "shared-requests" -> {
            approval.preview(PairState.Paired)
            shared.preview(
                SharedStage.Ready,
                listOf(
                    want("d3", "passkey_get", "Example Company 社内ポータル（本番環境）", "taro.yamada+engineering@example-company.co.jp", "claude-code", "https://accounts.very-long-subdomain.example-company.co.jp/login", 55),
                    want("d4", "", "GitHub", "octo-dev", "", "", 12),
                ),
                open = true, count = 12,
            )
        }
    }
}
