import Foundation

/// コア（Rust）が、端末の一覧の変更を承認してもらうために使う OS のパスキーの画面。
/// コアの処理のスレッドから呼ばれ、利用者の操作が終わるまで待つ。画面は PasskeySheet（Mac と共通）。
final class OSPasskeys: PlatformPasskeys {
    private func wait(_ show: @escaping @MainActor (@escaping (Result<PasskeySheetAnswer, PasskeySheetError>) -> Void) -> Void) throws -> PasskeySheetAnswer {
        dispatchPrecondition(condition: .notOnQueue(.main))
        let finished = DispatchSemaphore(value: 0)
        var result: Result<PasskeySheetAnswer, PasskeySheetError> = .failure(.unavailable)
        DispatchQueue.main.async {
            MainActor.assumeIsolated { show { result = $0; finished.signal() } }
        }
        finished.wait()
        switch result {
        case .success(let answer): return answer
        case .failure(.cancelled): throw PasskeyPromptError.Cancelled
        case .failure(.unavailable): throw PasskeyPromptError.Unavailable
        }
    }

    func create(rpId: String, name: String, userId: Data, challenge: Data, existing: [Data]) throws -> Data {
        try wait { PasskeySheet.create(rp: rpId, name: name, userID: userId, challenge: challenge, existing: existing, done: $0) }.attestation
    }

    func sign(rpId: String, challenge: Data, allowed: [Data]) throws -> PasskeySignature {
        let answer = try wait { PasskeySheet.sign(rp: rpId, challenge: challenge, allowed: allowed, done: $0) }
        return PasskeySignature(credentialId: answer.credentialID, authenticatorData: answer.authenticatorData, clientData: answer.clientData, signature: answer.signature)
    }
}
