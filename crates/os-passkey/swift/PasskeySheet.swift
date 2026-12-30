// OS のパスキーの画面を出す（macOS と iOS で共通）。端末の一覧の変更を、利用者に承認してもらうために使う。
//
// アプリと、パスキーの住所（ドメイン）の関連付けが要る（com.apple.developer.associated-domains の
// webcredentials と、ドメインに置く apple-app-site-association）。ないと、OS が必ず断る。
//
// 復旧でも同じパスキーを使えるように、作るときに PRF（パスキーから鍵を導く機能）も頼んでおく。

import AuthenticationServices

struct PasskeySheetAnswer {
    var credentialID = Data()
    /// 作ったとき: attestationObject。
    var attestation = Data()
    /// 署名したとき。
    var authenticatorData = Data()
    var clientData = Data()
    var signature = Data()
}

enum PasskeySheetError: Error {
    case cancelled
    case unavailable
}

@MainActor
final class PasskeySheet: NSObject, ASAuthorizationControllerDelegate, ASAuthorizationControllerPresentationContextProviding {
    private static var showing: PasskeySheet?
    private let done: (Result<PasskeySheetAnswer, PasskeySheetError>) -> Void

    private init(done: @escaping (Result<PasskeySheetAnswer, PasskeySheetError>) -> Void) {
        self.done = done
    }

    /// 新しいパスキーを作る。`existing` を持っている認証器には、重ねて作らない。
    static func create(rp: String, name: String, userID: Data, challenge: Data, existing: [Data], done: @escaping (Result<PasskeySheetAnswer, PasskeySheetError>) -> Void) {
        let platform = ASAuthorizationPlatformPublicKeyCredentialProvider(relyingPartyIdentifier: rp)
            .createCredentialRegistrationRequest(challenge: challenge, name: name, userID: userID)
        platform.userVerificationPreference = .required
        if #available(macOS 14.4, iOS 17.4, *) {
            platform.excludedCredentials = existing.map { ASAuthorizationPlatformPublicKeyCredentialDescriptor(credentialID: $0) }
        }
        if #available(macOS 15.0, iOS 18.0, *) { platform.prf = .checkForSupport }

        let key = ASAuthorizationSecurityKeyPublicKeyCredentialProvider(relyingPartyIdentifier: rp)
            .createCredentialRegistrationRequest(challenge: challenge, displayName: name, name: name, userID: userID)
        key.credentialParameters = [ASAuthorizationPublicKeyCredentialParameters(algorithm: .ES256)]
        key.userVerificationPreference = .required
        key.residentKeyPreference = .required
        key.excludedCredentials = existing.map { ASAuthorizationSecurityKeyPublicKeyCredentialDescriptor(credentialID: $0, transports: ASAuthorizationSecurityKeyPublicKeyCredentialDescriptor.Transport.allSupported) }
        show([platform, key], done)
    }

    /// `allowed` のどれかで署名してもらう。
    static func sign(rp: String, challenge: Data, allowed: [Data], done: @escaping (Result<PasskeySheetAnswer, PasskeySheetError>) -> Void) {
        let platform = ASAuthorizationPlatformPublicKeyCredentialProvider(relyingPartyIdentifier: rp).createCredentialAssertionRequest(challenge: challenge)
        platform.userVerificationPreference = .required
        platform.allowedCredentials = allowed.map { ASAuthorizationPlatformPublicKeyCredentialDescriptor(credentialID: $0) }
        let key = ASAuthorizationSecurityKeyPublicKeyCredentialProvider(relyingPartyIdentifier: rp).createCredentialAssertionRequest(challenge: challenge)
        key.userVerificationPreference = .required
        key.allowedCredentials = allowed.map { ASAuthorizationSecurityKeyPublicKeyCredentialDescriptor(credentialID: $0, transports: ASAuthorizationSecurityKeyPublicKeyCredentialDescriptor.Transport.allSupported) }
        show([platform, key], done)
    }

    private static func show(_ requests: [ASAuthorizationRequest], _ done: @escaping (Result<PasskeySheetAnswer, PasskeySheetError>) -> Void) {
        guard showing == nil else { return done(.failure(.unavailable)) }
        let sheet = PasskeySheet(done: done)
        showing = sheet
        let controller = ASAuthorizationController(authorizationRequests: requests)
        controller.delegate = sheet
        controller.presentationContextProvider = sheet
        controller.performRequests()
    }

    private func finish(_ result: Result<PasskeySheetAnswer, PasskeySheetError>) {
        PasskeySheet.showing = nil
        done(result)
    }

    func authorizationController(controller: ASAuthorizationController, didCompleteWithAuthorization authorization: ASAuthorization) {
        var answer = PasskeySheetAnswer()
        switch authorization.credential {
        case let made as ASAuthorizationPublicKeyCredentialRegistration:
            guard let attestation = made.rawAttestationObject else { return finish(.failure(.unavailable)) }
            (answer.credentialID, answer.attestation) = (made.credentialID, attestation)
        case let signed as ASAuthorizationPublicKeyCredentialAssertion:
            answer.credentialID = signed.credentialID
            answer.authenticatorData = signed.rawAuthenticatorData
            answer.clientData = signed.rawClientDataJSON
            answer.signature = signed.signature
        default: return finish(.failure(.unavailable))
        }
        finish(.success(answer))
    }

    func authorizationController(controller: ASAuthorizationController, didCompleteWithError error: Error) {
        finish(.failure((error as? ASAuthorizationError)?.code == .canceled ? .cancelled : .unavailable))
    }

    func presentationAnchor(for controller: ASAuthorizationController) -> ASPresentationAnchor {
        #if os(macOS)
        return NSApplication.shared.keyWindow ?? NSApplication.shared.windows.first ?? ASPresentationAnchor()
        #else
        let windows = UIApplication.shared.connectedScenes.compactMap { $0 as? UIWindowScene }.flatMap(\.windows)
        return windows.first(where: \.isKeyWindow) ?? windows.first ?? ASPresentationAnchor()
        #endif
    }
}
