// Rust から PasskeySheet を呼ぶ橋渡し（macOS）。中身は JSON で、バイト列は 16 進数。秘密は通らない。

import Foundation

private struct Request: Decodable {
    var create: Bool
    var rp: String
    var name: String
    var user_id: String
    var challenge: String
    var credentials: [String]
}

private struct Reply: Encodable {
    var credential_id: String
    var attestation: String
    var authenticator_data: String
    var client_data: String
    var signature: String
}

private func bytes(_ hex: String) -> Data {
    var data = Data()
    var rest = hex[...]
    while let byte = UInt8(rest.prefix(2), radix: 16) {
        data.append(byte)
        rest = rest.dropFirst(2)
    }
    return data
}

private func hex(_ data: Data) -> String { data.map { String(format: "%02x", $0) }.joined() }

/// 結果: 0 成功（JSON つき）、1 利用者がやめた、2 使えない。必ず 1 回だけ呼ぶ。
public typealias PasskeyCallback = @convention(c) (UnsafeMutableRawPointer?, Int32, UnsafePointer<CChar>?) -> Void

@_cdecl("nohack_passkey_ask")
public func nohackPasskeyAsk(_ json: UnsafePointer<CChar>, _ context: UnsafeMutableRawPointer?, _ callback: @escaping PasskeyCallback) {
    guard let r = try? JSONDecoder().decode(Request.self, from: Data(String(cString: json).utf8)) else { return callback(context, 2, nil) }
    DispatchQueue.main.async {
        MainActor.assumeIsolated {
            let done: (Result<PasskeySheetAnswer, PasskeySheetError>) -> Void = { result in
                switch result {
                case .success(let a):
                    let reply = Reply(credential_id: hex(a.credentialID), attestation: hex(a.attestation), authenticator_data: hex(a.authenticatorData), client_data: hex(a.clientData), signature: hex(a.signature))
                    guard let text = (try? JSONEncoder().encode(reply)).flatMap({ String(data: $0, encoding: .utf8) }) else { return callback(context, 2, nil) }
                    text.withCString { callback(context, 0, $0) }
                case .failure(let e): callback(context, e == .cancelled ? 1 : 2, nil)
                }
            }
            let credentials = r.credentials.map(bytes)
            if r.create {
                PasskeySheet.create(rp: r.rp, name: r.name, userID: bytes(r.user_id), challenge: bytes(r.challenge), existing: credentials, done: done)
            } else {
                PasskeySheet.sign(rp: r.rp, challenge: bytes(r.challenge), allowed: credentials, done: done)
            }
        }
    }
}
