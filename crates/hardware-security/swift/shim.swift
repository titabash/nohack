// Secure Enclave への薄い橋渡し。Rust から C ABI で呼ぶ。
//
// CryptoKit の SecureEnclave 鍵を使う。鍵はキーチェーンに保存せず、Secure Enclave が
// この端末専用に包んだデータ（dataRepresentation）を呼び出し側が保持する。
// このデータは他の端末では使えず、秘密鍵の中身は取り出せない。
// アクセス制御（生体認証など）は付けていないので、確認ダイアログは出ない。
//
// 戻り値: 0 = 成功、-1 = Secure Enclave の操作に失敗、-2 = 引数またはバッファが不正。

import CryptoKit
import Foundation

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

@_cdecl("nh_se_available")
public func nhSeAvailable() -> Int32 {
    SecureEnclave.isAvailable ? 1 : 0
}

/// kind: 0 = 署名鍵、1 = 鍵合意鍵
@_cdecl("nh_se_generate")
public func nhSeGenerate(_ kind: Int32, _ out: UnsafeMutablePointer<UInt8>?, _ cap: Int, _ outLen: UnsafeMutablePointer<Int>?) -> Int32 {
    do {
        switch kind {
        case 0: return emit(try SecureEnclave.P256.Signing.PrivateKey().dataRepresentation, out, cap, outLen)
        case 1: return emit(try SecureEnclave.P256.KeyAgreement.PrivateKey().dataRepresentation, out, cap, outLen)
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
public func nhSeSign(_ blob: UnsafePointer<UInt8>?, _ blobLen: Int, _ msg: UnsafePointer<UInt8>?, _ msgLen: Int, _ out: UnsafeMutablePointer<UInt8>?, _ cap: Int, _ outLen: UnsafeMutablePointer<Int>?) -> Int32 {
    guard let blob = input(blob, blobLen), let msg = input(msg, msgLen) else { return -2 }
    do {
        let key = try SecureEnclave.P256.Signing.PrivateKey(dataRepresentation: blob)
        return emit(try key.signature(for: msg).derRepresentation, out, cap, outLen)
    } catch {
        return -1
    }
}

/// 相手の公開鍵（X9.63）との ECDH 共有値（32 バイト）を返す。そのまま鍵に使わず KDF に通すこと。
@_cdecl("nh_se_key_agreement")
public func nhSeKeyAgreement(_ blob: UnsafePointer<UInt8>?, _ blobLen: Int, _ peer: UnsafePointer<UInt8>?, _ peerLen: Int, _ out: UnsafeMutablePointer<UInt8>?, _ cap: Int, _ outLen: UnsafeMutablePointer<Int>?) -> Int32 {
    guard let blob = input(blob, blobLen), let peer = input(peer, peerLen) else { return -2 }
    do {
        let key = try SecureEnclave.P256.KeyAgreement.PrivateKey(dataRepresentation: blob)
        let peerKey = try P256.KeyAgreement.PublicKey(x963Representation: peer)
        let shared = try key.sharedSecretFromKeyAgreement(with: peerKey)
        return shared.withUnsafeBytes { emit(Data($0), out, cap, outLen) }
    } catch {
        return -1
    }
}
