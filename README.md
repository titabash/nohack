# NoHack（仮称）

人間と AI のための分散型パスワードマネージャー。開発元: Moon Technica。

**状態: Phase 0（PoC）。未監査。実際の認証情報を入れないでください。**

製品名は仮のものです。crate 名には製品名を入れていないので、改名はディレクトリ名と表示名の変更で済みます。

## いまあるもの

Phase 0 の検証対象（閾値復号、DKG、構成合意、復旧、ライセンス、TEE）の PoC と、
Standard モード（端末 1 台）の Vault、macOS のメニューバー常駐アプリがあります。
複数端末での分散鍵生成と共同復号は、P2P 通信（Iroh）越しに動くところまでできています（アプリへの組み込みはまだ）。
Chrome 拡張（自動入力）もあります。P2P 同期、Advanced モードの実運用、モバイルはまだありません。

| 場所 | 内容 |
|---|---|
| `crates/crypto-core` | 項目単位の AEAD（XChaCha20-Poly1305）、AAD の結び付け、HKDF による鍵導出 |
| `crates/threshold` | Ristretto255 上の DKG と TDH2 型の閾値復号。暗号文と復号シェアを DLEQ 証明で検証 |
| `crates/recovery-engine` | 復旧鍵、2-of-3 の断片への分割と復元、DEK の復旧用鍵包 |
| `crates/protocol` | 端末構成の鎖（世代・直前ハッシュ・共同署名）、巻き戻しの拒否、分岐の検出 |
| `crates/policy-engine` | ピア側の認可（デフォルト拒否、項目の範囲、レート制限、累積上限） |
| `crates/license` | COSE_Sign1 / EdDSA のライセンストークン、オフライン検証、ライセンス鍵の所持証明 |
| `crates/hardware-security` | ハードウェア鍵の抽象、macOS Secure Enclave の実装、端末宛ての封印 |
| `crates/storage` | 暗号化済みデータの保存（SQLite）。平文も鍵も扱わない |
| `crates/vault-core` | Vault 本体。作成、施錠・解錠、項目の追加・更新・削除、復旧断片による復旧 |
| `apps/desktop/src-tauri` | メニューバー常駐アプリ（Tauri v2）。Vault と鍵を持つ側 |
| `apps/desktop/ui` | 画面（Leptos / WASM）。鍵を持たず、コマンドを呼ぶだけ |
| `crates/sync-engine` | 端末間のやり取り。名簿の承認、分散鍵生成、復号シェアの依頼と認可（通信方式に依存しない） |
| `crates/p2p-transport` | Iroh（QUIC）による端末間通信。接続鍵と端末の識別子を同じにして相手を認証 |
| `crates/browser-protocol` | 拡張とデスクトップアプリの通信形式、オリジンの正規化と照合 |
| `apps/browser-extension/extension` | Chrome 拡張（Manifest V3、ポップアップのみ。ビルド不要の素の JS） |
| `apps/browser-extension/native-host` | Chrome が起動する中継プログラム。Vault にも鍵にも触れない |
| `verification/poc` | 3 台の端末を模擬した通しシナリオ |

```bash
cargo run -p poc
```

全体のテストはデスクトップアプリを含むので、先に下の手順で画面をビルドしておきます（`apps/desktop/ui/dist` がないとビルドできません）。

```bash
cargo test --workspace
```

macOS でのビルドには Xcode（swiftc）が必要です。Secure Enclave のテストはキーチェーンに項目を作らず、確認ダイアログも出しません。

### デスクトップアプリ

画面のビルドに WASM ターゲットと trunk が必要です。

```bash
rustup target add wasm32-unknown-unknown
```

```bash
cargo install trunk --version "^0.21" --locked
```

画面をビルドしてから、アプリを起動します。メニューバーに南京錠のアイコンが出ます。

```bash
(cd apps/desktop/ui && trunk build --release)
```

```bash
cargo run -p desktop
```

- Vault は `~/Library/Application Support/com.moontechnica.nohack.dev/vault.db` に保存します。`NOHACK_DATA_DIR` で置き場所を変えられます。
- アプリ専用のパスワードはありません。ロック解除は端末の本人確認（Touch ID、使えないときは Mac のログインパスワード）で行います。パスキーと同じ考え方で、本人確認の条件は Secure Enclave の鍵そのものに結び付いています。
- Vault 秘密鍵は Secure Enclave でしか取り出せません。データベースのファイルを持ち出しても開けません。Mac を失ったときは復旧断片で復旧します。
- 操作がないまま 5 分たつと施錠します。コピーしたパスワードは 30 秒後にクリップボードから消します。
- パスワードのコピーは Rust 側で行い、画面（WebView）を通りません。画面がパスワードを受け取るのは編集画面を開いたときだけです。
- Standard モードは単独で復号できます。解錠中に端末を乗っ取られれば全項目を読まれます。

### Chrome 拡張

```text
拡張（ポップアップ） ⇄ Native Messaging ⇄ 中継プログラム ⇄ Unix ソケット ⇄ デスクトップアプリ
```

1. 中継プログラムをビルドして Chrome に登録します。登録は
   `~/Library/Application Support/Google/Chrome/NativeMessagingHosts/com.moontechnica.nohack.json` を書き込みます。

   ```bash
   cargo build -p nohack-native-host
   ```

   ```bash
   ./target/debug/nohack-native-host install
   ```

2. Chrome の `chrome://extensions` で「デベロッパー モード」を有効にし、「パッケージ化されていない拡張機能を読み込む」で `apps/browser-extension/extension` を選びます。拡張の ID は `hegckmhilbokehmpffklegbddlknokfo` になります（`manifest.json` の `key` で固定）。
3. デスクトップアプリを起動して解錠し、ログインページで拡張のアイコンを押して項目を選びます。

- 拡張の権限は `nativeMessaging` `activeTab` `scripting` だけです。常駐スクリプトもサイトへの常時アクセス権もなく、アイコンを押したタブにだけ触れます。
- 表示されるのは、ページのオリジン（スキーム・ホスト・ポート）と項目の URL のオリジンが完全に一致する項目だけです。サブドメインや似た名前は一致とみなしません。https 以外は localhost を除いて対象外です。
- 判断はデスクトップアプリが行います。許可した拡張 ID 以外からの要求、施錠中の要求には何も返しません。拡張から解錠はできません。
- 一覧にパスワードは含めません。パスワードが拡張に渡るのは、項目を選び、デスクトップアプリの確認画面で「許可して入力」を押したときの 1 件だけです。
- 確認画面には入力先のサイトと項目を表示します。30 秒答えがなければ拒否、確認待ちの最中の別の要求は即拒否、施錠すると確認待ちも取り消します。許可した後も、項目が書き換えられていたり施錠されていたりすれば渡しません。

### 採用しているライブラリ

暗号の基本部品は自作せず、広く使われ保守が続いているものに限っています。

| 用途 | ライブラリ | 根拠 |
|---|---|---|
| AEAD、HKDF、SHA-2、P-256 | RustCrypto（`chacha20poly1305` `hkdf` `sha2` `p256`） | Rust の暗号実装の事実上の標準。`chacha20poly1305` は NCC Group の監査あり |
| Ristretto255、Ed25519 | `curve25519-dalek` `ed25519-dalek` | Signal など多数の製品で利用。過去に第三者監査あり |
| COSE | `coset` | Google が保守 |
| SQLite | `rusqlite`（SQLite 同梱） | Rust の SQLite バインディングの標準 |
| デスクトップ | `tauri` v2 | 外部監査を受けて公開されている安定版 |
| 画面 | `leptos` 0.8 | Rust 製 UI で利用者が多い安定版 |
| クリップボード | `arboard` | 1Password が保守 |
| P2P 通信 | `iroh` 1.x | n0 が開発する QUIC ベースの P2P ライブラリ。1.0 以降の安定版。依存 crate が多いので、供給網の点検（cargo-deny / cargo-audit）を導入予定 |
| URL の解析 | `url` | Servo プロジェクト。WHATWG URL 仕様の実装として Rust の標準 |

監査の有無と範囲は、採用を確定する前に各プロジェクトの公開資料で改めて確認してください（ここでは再検証していません）。
閾値復号（DKG・TDH2）だけは、要件に合う監査済みライブラリを選定できておらず、上記の部品の上に自前で組んでいます。

## PoC の限界

PoC で分かったこと、まだ決まっていないことです。

- **閾値復号の方式**: TDH2 型の構成を自前で実装しています。監査済みのライブラリではありません。方式の選定と、既存ライブラリを使うかどうかは未決です。
- **DKG**: 不正なディーラーを見つけたら中断するだけで、苦情処理と除外のラウンドがありません。joint-Feldman は公開鍵の分布を偏らせられることが知られています。配布経路（暗号化・認証された通信路）と同報の一貫性は呼び出し側の責任です。
- **失効**: 鍵世代を上げて全項目を包み直す方式だけを実装しています。公開鍵を変えない再分散は未実装です。失効した端末が既に得た平文と旧世代の暗号文は保護できません。
- **構成合意**: 分岐は防げず、2 つの構成を見比べたときに検出して二重署名した端末を特定するところまでです。全端末を失った後の復旧では、最新の構成を外部から確かめる手段がありません。
- **Secure Enclave**: 扱えるのは P-256 の署名と ECDH だけで、Ristretto255 上の閾値演算は中で実行できません。鍵断片は Secure Enclave の鍵で包んで保存し、使うときに通常のメモリへ展開することになります（この包む処理は未実装）。また、キーチェーンを使わない方式では「鍵の削除」がハンドルの破棄にしかならず、同じ端末上に写しが残っていれば使えます。
- **認可**: 許可の永続化、署名付きの配布、複数ピア間での使用量の共有がありません。項目鍵の更新のような全項目に触れる操作をどう承認するかも未設計です。
- **ライセンス**: 購入証明の検証、二重発行の防止、即時失効、時計の巻き戻し対策は含みません。
- **Vault（Standard モード）**: 行ごと古い版に戻す改ざんは、この端末だけでは検出できません（同期時に他の端末の状態と照合する設計）。解錠には端末の本人確認が必要ですが、Mac のログインパスワードを知っていて端末を操作できる人は解錠できます（パスキーと同じ前提）。本人確認の画面を通す解錠は、自動テストでは実行していません（確認画面を出さない鍵で代用）。解錠中の秘密鍵は通常のメモリにあります。
- **端末間のやり取り（Advanced モード）**: 分散鍵生成と共同復号が通信越しに動くだけで、アプリには未組み込みです。項目の同期、端末の状態の永続化（鍵断片を本人確認つきの鍵で封印して保存）、ペアリングの画面、端末の追加・失効は未実装です。分散鍵生成は 1 台でも応答しなければ中断します。公開リレーを使う設定では、端末の識別子と接続元の情報が n0 のサーバーに伝わります（自前のリレーは未対応）。Mac 以外の端末はまだありません。
- **Chrome 拡張**: 同じ利用者権限で動く別のプロセスは、中継プログラムを直接起動するかソケットにつないで拡張になりすませます。認証情報は確認画面で許可しない限り渡りませんが、「あるサイトの項目の題名とユーザー名の一覧」は確認なしで取得できます。接続元の検査（中継プログラムと起動元ブラウザの署名の確認）は、配布用の署名を用意してから実装する予定です。確認画面のボタンを合成入力で押すにはアクセシビリティの許可が要りますが、Touch ID などの本人確認はまだ付けていません。入力欄の検出は単純で、iframe 内のフォームや 2 段階のログイン画面には弱いです。保存の提案、Passkey、Chrome 以外のブラウザは未対応。
- **デスクトップアプリ**: 署名・公証・自動更新は未設定。自動入力、スリープ時の施錠、生体認証での解錠は未実装。
- **その他**: 耐量子は未検討。形式検証（Tamarin / ProVerif / TLA+）とファジングは未着手。TPM 2.0、Android Keystore、iOS は未実装。

## これから作るもの

```text
apps/ios                SwiftUI の薄いシェル + AutoFill Credential Provider 拡張（UniFFI で Rust コアを呼ぶ）
apps/android            Kotlin の薄いシェル + Autofill Service / Credential Manager（UniFFI）
apps/cli
services/{relay,mcp,license-issuer}
```

## ライセンス

AGPL-3.0-only と商用ライセンスのデュアルライセンスを予定しています。LICENSE ファイルの本文は未配置です。
