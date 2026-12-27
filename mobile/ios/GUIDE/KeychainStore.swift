import Foundation
import Security

/// Platform secret store (ADR 0011): iOS Keychain only, never a file fallback.
/// Service `GUIDE/<profile>`, account = item name, readable after first unlock, this device only.
final class KeychainStore: SecretStore, @unchecked Sendable {
    private let service: String
    private let lock = NSLock()

    init(profile: String) {
        service = "GUIDE/\(profile)"
    }

    /// Remove every GUIDE item of this app (all profiles); used only on a fresh install. False: some
    /// may still be there (the Keychain is locked until the first unlock), try again later.
    static func deleteAll() -> Bool {
        let q: [String: Any] = [kSecClass as String: kSecClassGenericPassword]
        var out: CFTypeRef?
        let all: [String: Any] = q.merging([
            kSecMatchLimit as String: kSecMatchLimitAll,
            kSecReturnAttributes as String: true,
        ]) { $1 }
        let found = SecItemCopyMatching(all as CFDictionary, &out)
        if found == errSecItemNotFound { return true }
        guard found == errSecSuccess, let items = out as? [[String: Any]] else { return false }
        var clean = true
        for item in items {
            guard let svc = item[kSecAttrService as String] as? String, svc.hasPrefix("GUIDE/") else { continue }
            // The first call removes all items of a service, so the next ones find nothing.
            let st = SecItemDelete([kSecClass as String: kSecClassGenericPassword, kSecAttrService as String: svc] as CFDictionary)
            clean = clean && (st == errSecSuccess || st == errSecItemNotFound)
        }
        return clean
    }

    private func query(_ item: String) -> [String: Any] {
        [
            kSecClass as String: kSecClassGenericPassword,
            kSecAttrService as String: service,
            kSecAttrAccount as String: item,
            kSecAttrSynchronizable as String: false,
        ]
    }

    private func fail(_ status: OSStatus, _ op: String) -> SecretStoreError {
        let msg = (SecCopyErrorMessageString(status, nil) as String?) ?? "OSStatus \(status)"
        // Locked device / data protection not available yet: the core must retry later.
        if status == errSecInteractionNotAllowed || status == errSecNotAvailable {
            return .Unavailable(message: "Anahtar Zinciri kilitli (\(op)): \(msg)")
        }
        return .Failed(message: "Anahtar Zinciri \(op): \(msg)")
    }

    func get(item: String) throws -> Data? {
        lock.lock(); defer { lock.unlock() }
        var q = query(item)
        q[kSecReturnData as String] = true
        q[kSecMatchLimit as String] = kSecMatchLimitOne
        var out: CFTypeRef?
        let st = SecItemCopyMatching(q as CFDictionary, &out)
        switch st {
        case errSecSuccess: return out as? Data
        case errSecItemNotFound: return nil
        default: throw fail(st, "okuma")
        }
    }

    /// Atomic: update in place when present, otherwise add. Never delete-then-add.
    func set(item: String, value: Data) throws {
        lock.lock(); defer { lock.unlock() }
        let attrs: [String: Any] = [
            kSecValueData as String: value,
            kSecAttrAccessible as String: kSecAttrAccessibleAfterFirstUnlockThisDeviceOnly,
        ]
        var st = SecItemUpdate(query(item) as CFDictionary, attrs as CFDictionary)
        if st == errSecItemNotFound {
            var q = query(item)
            q.merge(attrs) { _, n in n }
            st = SecItemAdd(q as CFDictionary, nil)
            if st == errSecDuplicateItem { // lost a race with another writer: update again
                st = SecItemUpdate(query(item) as CFDictionary, attrs as CFDictionary)
            }
        }
        guard st == errSecSuccess else { throw fail(st, "yazma") }
    }

    func delete(item: String) throws {
        lock.lock(); defer { lock.unlock() }
        let st = SecItemDelete(query(item) as CFDictionary)
        guard st == errSecSuccess || st == errSecItemNotFound else { throw fail(st, "silme") }
    }
}
