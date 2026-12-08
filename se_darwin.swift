import CryptoKit
import Darwin
import Foundation
import LocalAuthentication
import Security

private let recordVersion: UInt8 = 1
private let mlkem1024CapsuleLen = 1568

private func writeErr(_ msg: String, _ buf: UnsafeMutablePointer<CChar>?, _ len: Int) {
    guard let buf, len > 0 else { return }
    let utf8 = Array(msg.utf8.prefix(len - 1)) + [0]
    utf8.withUnsafeBytes { src in
        if let base = src.baseAddress {
            memcpy(buf, base, utf8.count)
        }
    }
}

@_optimize(none)
private func wipe(_ data: inout Data) {
    data.withUnsafeMutableBytes { ptr in
        if let base = ptr.baseAddress {
            _ = memset_s(base, ptr.count, 0, ptr.count)
        }
    }
}

@_cdecl("magpie_se_is_available")
public func magpie_se_is_available() -> Int32 {
    return SecureEnclave.isAvailable ? 1 : 0
}

@_cdecl("magpie_se_create_and_store")
public func magpie_se_create_and_store(
    _ servicePtr: UnsafePointer<CChar>?,
    _ accountPtr: UnsafePointer<CChar>?,
    _ outKey32: UnsafeMutablePointer<UInt8>?,
    _ errBuf: UnsafeMutablePointer<CChar>?,
    _ errLen: Int
) -> Int32 {
    guard #available(macOS 26.0, *) else {
        writeErr("requires macOS 26.0+", errBuf, errLen)
        return -1
    }
    guard SecureEnclave.isAvailable else {
        writeErr("Secure Enclave unavailable", errBuf, errLen)
        return -1
    }
    guard let servicePtr, let accountPtr, let outKey32 else {
        writeErr("invalid null pointer argument", errBuf, errLen)
        return -1
    }
    let service = String(cString: servicePtr)
    let account = String(cString: accountPtr)

    do {
        // Uses documented default SecAccessControl: AfterFirstUnlockThisDeviceOnly, empty flags [] (no Touch ID prompt).
        let seKey = try SecureEnclave.MLKEM1024.PrivateKey.generate()
        let enc = try seKey.publicKey.encapsulate()
        guard enc.encapsulated.count == mlkem1024CapsuleLen else {
            writeErr("unexpected ML-KEM-1024 capsule size: \(enc.encapsulated.count)", errBuf, errLen)
            return -1
        }

        var record = Data(capacity: 1 + mlkem1024CapsuleLen + seKey.dataRepresentation.count)
        record.append(recordVersion)
        record.append(enc.encapsulated)
        record.append(seKey.dataRepresentation)

        let baseQuery: [String: Any] = [
            kSecClass as String: kSecClassGenericPassword,
            kSecAttrService as String: service,
            kSecAttrAccount as String: account,
            kSecUseDataProtectionKeychain as String: true,
            kSecAttrSynchronizable as String: false,
        ]
        _ = SecItemDelete(baseQuery as CFDictionary)

        var addQuery = baseQuery
        addQuery[kSecValueData as String] = record
        addQuery[kSecAttrAccessible as String] = kSecAttrAccessibleAfterFirstUnlockThisDeviceOnly
        let status = SecItemAdd(addQuery as CFDictionary, nil)
        guard status == errSecSuccess else {
            writeErr("SecItemAdd failed with OSStatus \(status)", errBuf, errLen)
            return status
        }

        var secretBytes = enc.sharedSecret.withUnsafeBytes { Data($0) }
        defer { wipe(&secretBytes) }
        guard secretBytes.count == 32 else {
            writeErr("unexpected shared secret length: \(secretBytes.count)", errBuf, errLen)
            return -1
        }
        secretBytes.copyBytes(to: outKey32, count: 32)
        return 0
    } catch {
        writeErr("SecureEnclave MLKEM1024 create/encapsulate failed: \(error)", errBuf, errLen)
        return -1
    }
}

@_cdecl("magpie_se_load_and_decapsulate")
public func magpie_se_load_and_decapsulate(
    _ servicePtr: UnsafePointer<CChar>?,
    _ accountPtr: UnsafePointer<CChar>?,
    _ outKey32: UnsafeMutablePointer<UInt8>?,
    _ outRecordLen: UnsafeMutablePointer<Int>?,
    _ errBuf: UnsafeMutablePointer<CChar>?,
    _ errLen: Int
) -> Int32 {
    guard #available(macOS 26.0, *) else {
        writeErr("requires macOS 26.0+", errBuf, errLen)
        return -1
    }
    guard SecureEnclave.isAvailable else {
        writeErr("Secure Enclave unavailable", errBuf, errLen)
        return -1
    }
    guard let servicePtr, let accountPtr, let outKey32 else {
        writeErr("invalid null pointer argument", errBuf, errLen)
        return -1
    }
    let service = String(cString: servicePtr)
    let account = String(cString: accountPtr)

    let ctx = LAContext()
    ctx.interactionNotAllowed = true

    let query: [String: Any] = [
        kSecClass as String: kSecClassGenericPassword,
        kSecAttrService as String: service,
        kSecAttrAccount as String: account,
        kSecUseDataProtectionKeychain as String: true,
        kSecAttrSynchronizable as String: false,
        kSecUseAuthenticationContext as String: ctx,
        kSecReturnData as String: true,
        kSecMatchLimit as String: kSecMatchLimitOne,
    ]
    var item: CFTypeRef?
    let status = SecItemCopyMatching(query as CFDictionary, &item)
    if status == errSecItemNotFound {
        writeErr("keychain item not found (OSStatus \(status))", errBuf, errLen)
        return -2
    }
    guard status == errSecSuccess, let record = item as? Data else {
        writeErr("SecItemCopyMatching failed with OSStatus \(status)", errBuf, errLen)
        return status != 0 ? status : -1
    }
    outRecordLen?.pointee = record.count

    guard record.count > 1 + mlkem1024CapsuleLen else {
        writeErr("corrupt vault record length: \(record.count)", errBuf, errLen)
        return -1
    }
    guard record[record.startIndex] == recordVersion else {
        writeErr("unsupported vault record version: \(record[record.startIndex])", errBuf, errLen)
        return -1
    }
    let capsuleStart = record.startIndex + 1
    let tokenStart = capsuleStart + mlkem1024CapsuleLen
    let capsule = record.subdata(in: capsuleStart..<tokenStart)
    let keyToken = record.subdata(in: tokenStart..<record.endIndex)

    do {
        let seKey = try SecureEnclave.MLKEM1024.PrivateKey(
            dataRepresentation: keyToken,
            authenticationContext: ctx
        )
        let sharedSecret = try seKey.decapsulate(capsule)
        var secretBytes = sharedSecret.withUnsafeBytes { Data($0) }
        defer { wipe(&secretBytes) }
        guard secretBytes.count == 32 else {
            writeErr("unexpected decapsulated key length: \(secretBytes.count)", errBuf, errLen)
            return -1
        }
        secretBytes.copyBytes(to: outKey32, count: 32)
        return 0
    } catch {
        writeErr("SecureEnclave MLKEM1024 decapsulate failed: \(error)", errBuf, errLen)
        return -1
    }
}

@_cdecl("magpie_se_delete_item")
public func magpie_se_delete_item(
    _ servicePtr: UnsafePointer<CChar>?,
    _ accountPtr: UnsafePointer<CChar>?,
    _ errBuf: UnsafeMutablePointer<CChar>?,
    _ errLen: Int
) -> Int32 {
    guard let servicePtr, let accountPtr else {
        writeErr("invalid null pointer argument", errBuf, errLen)
        return -1
    }
    let query: [String: Any] = [
        kSecClass as String: kSecClassGenericPassword,
        kSecAttrService as String: String(cString: servicePtr),
        kSecAttrAccount as String: String(cString: accountPtr),
        kSecUseDataProtectionKeychain as String: true,
        kSecAttrSynchronizable as String: false,
    ]
    let status = SecItemDelete(query as CFDictionary)
    if status == errSecSuccess || status == errSecItemNotFound {
        return 0
    }
    writeErr("SecItemDelete failed with OSStatus \(status)", errBuf, errLen)
    return status
}
