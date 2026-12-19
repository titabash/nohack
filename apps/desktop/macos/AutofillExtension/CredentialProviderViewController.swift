// NoHack の Mac の自動入力の拡張。
//
// 今の役目は、ほかのパスワードマネージャーの「ほかのアプリに書き出す」の書き出し先に NoHack を出すこと
// （FIDO Credential Exchange。Info.plist の SupportsCredentialExchange）。受け取りそのものは NoHack の
// アプリ本体が行う（OS がアプリを起こして渡す）。
//
// Mac 全体での自動入力（Safari やアプリのログイン画面で候補を出す）はまだ行わない。OS から候補を
// 求められたら、ブラウザ拡張か NoHack のアプリを使うよう案内して閉じる。

import AppKit
import AuthenticationServices

final class CredentialProviderViewController: ASCredentialProviderViewController {
    override func loadView() {
        let title = NSTextField(wrappingLabelWithString: String(localized: "NoHack の自動入力は、ブラウザ拡張と NoHack のアプリで使えます。"))
        title.font = .systemFont(ofSize: 13, weight: .semibold)
        let detail = NSTextField(wrappingLabelWithString: String(localized: "Mac の自動入力の候補には、まだ出せません。"))
        detail.textColor = .secondaryLabelColor
        let close = NSButton(title: String(localized: "閉じる"), target: self, action: #selector(cancel))
        close.keyEquivalent = "\r"
        let stack = NSStackView(views: [title, detail, close])
        stack.orientation = .vertical
        stack.alignment = .leading
        stack.spacing = 10
        stack.edgeInsets = NSEdgeInsets(top: 20, left: 20, bottom: 20, right: 20)
        stack.widthAnchor.constraint(equalToConstant: 360).isActive = true
        view = stack
    }

    @available(macOS 14.0, *)
    override func provideCredentialWithoutUserInteraction(for credentialRequest: any ASCredentialRequest) {
        extensionContext.cancelRequest(withError: NSError(domain: ASExtensionErrorDomain, code: ASExtensionError.userInteractionRequired.rawValue))
    }

    override func provideCredentialWithoutUserInteraction(for credentialIdentity: ASPasswordCredentialIdentity) {
        extensionContext.cancelRequest(withError: NSError(domain: ASExtensionErrorDomain, code: ASExtensionError.userInteractionRequired.rawValue))
    }

    @objc private func cancel() {
        extensionContext.cancelRequest(withError: NSError(domain: ASExtensionErrorDomain, code: ASExtensionError.userCanceled.rawValue))
    }
}
