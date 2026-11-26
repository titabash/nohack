// Secure Enclave への薄い橋渡し。Rust から C ABI で呼ぶ。
//
// CryptoKit の SecureEnclave 鍵を使う。鍵はキーチェーンに保存せず、Secure Enclave が
// この端末専用に包んだデータ（dataRepresentation）を呼び出し側が保持する。
// このデータは他の端末では使えず、秘密鍵の中身は取り出せない。
// 鍵には「本人確認を通さないと使えない」条件を付けられる（protection = 1）。
// 条件は鍵そのものに結び付き、Secure Enclave が強制する。確認は Touch ID、
// 使えない場合は macOS のログインパスワード（Mac のパスキーと同じ扱い）。
// 条件を付けない鍵（protection = 0）は確認ダイアログを出さない。
//
// 戻り値: 0 = 成功、-1 = Secure Enclave の操作に失敗、-2 = 引数またはバッファが不正、
//        -3 = 利用者が本人確認を取り消した、または本人確認に失敗した。

import CryptoKit
import Foundation
import LocalAuthentication

private func emit(_ data: Data, _ out: UnsafeMutablePointer<UInt8>?, _ cap: Int, _ outLen: UnsafeMutablePointer<Int>?) -> Int32 {
    guard let out, let outLen, data.count <= cap else { return -2 }
    data.copyBytes(to: out, count: data.count)
    outLen.pointee = data.count
    return 0
}

private func input(_ ptr: UnsafePointer<UInt8>?, _ len: Int) -> Data? {
    guard let ptr, len >= 0 else { return nil }
    return Data(bytes: ptr, count: len)
}

private func context(_ reason: UnsafePointer<CChar>?) -> LAContext {
    let ctx = LAContext()
    if let reason { ctx.localizedReason = String(cString: reason) }
    return ctx
}

private func status(_ error: Error) -> Int32 {
    if error is LAError { return -3 }
    let ns = error as NSError
    return ns.domain == LAError.errorDomain ? -3 : -1
}

private func accessControl(_ protection: Int32) -> SecAccessControl? {
    let flags: SecAccessControlCreateFlags = protection == 1 ? [.privateKeyUsage, .userPresence] : [.privateKeyUsage]
    return SecAccessControlCreateWithFlags(nil, kSecAttrAccessibleWhenUnlockedThisDeviceOnly, flags, nil)
}

@_cdecl("nh_se_available")
public func nhSeAvailable() -> Int32 {
    SecureEnclave.isAvailable ? 1 : 0
}

/// kind: 0 = 署名鍵、1 = 鍵合意鍵。protection: 0 = 条件なし、1 = 使うたびに本人確認。
/// 生成そのものは本人確認を求めない。
@_cdecl("nh_se_generate")
public func nhSeGenerate(_ kind: Int32, _ protection: Int32, _ out: UnsafeMutablePointer<UInt8>?, _ cap: Int, _ outLen: UnsafeMutablePointer<Int>?) -> Int32 {
    guard protection == 0 || protection == 1, let ac = accessControl(protection) else { return -2 }
    do {
        switch kind {
        case 0: return emit(try SecureEnclave.P256.Signing.PrivateKey(accessControl: ac).dataRepresentation, out, cap, outLen)
        case 1: return emit(try SecureEnclave.P256.KeyAgreement.PrivateKey(accessControl: ac).dataRepresentation, out, cap, outLen)
        default: return -2
        }
    } catch {
        return -1
    }
}

/// 公開鍵を X9.63 非圧縮形式（65 バイト）で返す。
@_cdecl("nh_se_public_key")
public func nhSePublicKey(_ kind: Int32, _ blob: UnsafePointer<UInt8>?, _ blobLen: Int, _ out: UnsafeMutablePointer<UInt8>?, _ cap: Int, _ outLen: UnsafeMutablePointer<Int>?) -> Int32 {
    guard let blob = input(blob, blobLen) else { return -2 }
    do {
        switch kind {
        case 0: return emit(try SecureEnclave.P256.Signing.PrivateKey(dataRepresentation: blob).publicKey.x963Representation, out, cap, outLen)
        case 1: return emit(try SecureEnclave.P256.KeyAgreement.PrivateKey(dataRepresentation: blob).publicKey.x963Representation, out, cap, outLen)
        default: return -2
        }
    } catch {
        return -1
    }
}

/// メッセージの SHA-256 に対する ECDSA 署名を DER 形式で返す。
@_cdecl("nh_se_sign")
public func nhSeSign(_ reason: UnsafePointer<CChar>?, _ blob: UnsafePointer<UInt8>?, _ blobLen: Int, _ msg: UnsafePointer<UInt8>?, _ msgLen: Int, _ out: UnsafeMutablePointer<UInt8>?, _ cap: Int, _ outLen: UnsafeMutablePointer<Int>?) -> Int32 {
    guard let blob = input(blob, blobLen), let msg = input(msg, msgLen) else { return -2 }
    do {
        let key = try SecureEnclave.P256.Signing.PrivateKey(dataRepresentation: blob, authenticationContext: context(reason))
        return emit(try key.signature(for: msg).derRepresentation, out, cap, outLen)
    } catch {
        return status(error)
    }
}

/// 相手の公開鍵（X9.63）との ECDH 共有値（32 バイト）を返す。そのまま鍵に使わず KDF に通すこと。
@_cdecl("nh_se_key_agreement")
public func nhSeKeyAgreement(_ reason: UnsafePointer<CChar>?, _ blob: UnsafePointer<UInt8>?, _ blobLen: Int, _ peer: UnsafePointer<UInt8>?, _ peerLen: Int, _ out: UnsafeMutablePointer<UInt8>?, _ cap: Int, _ outLen: UnsafeMutablePointer<Int>?) -> Int32 {
    guard let blob = input(blob, blobLen), let peer = input(peer, peerLen) else { return -2 }
    do {
        let key = try SecureEnclave.P256.KeyAgreement.PrivateKey(dataRepresentation: blob, authenticationContext: context(reason))
        let peerKey = try P256.KeyAgreement.PublicKey(x963Representation: peer)
        let shared = try key.sharedSecretFromKeyAgreement(with: peerKey)
        return shared.withUnsafeBytes { emit(Data($0), out, cap, outLen) }
    } catch {
        return status(error)
    }
}
