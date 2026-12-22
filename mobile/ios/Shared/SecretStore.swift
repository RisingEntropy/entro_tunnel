import Foundation
import Security

struct ServerSecrets: Codable, Equatable, Sendable {
    var token: String
    var noisePSK: String
}

/// Tokens and PSKs, one Keychain item per server. The app group doubles as the
/// Keychain access group, so the extension reads the same items.
struct SecretStore: Sendable {
    var service = "EntroTunnel.server"
    var accessGroup: String? = AppGroup.isAvailable ? AppGroup.identifier : nil

    struct KeychainError: LocalizedError {
        let status: OSStatus
        var errorDescription: String? {
            "Keychain: \(SecCopyErrorMessageString(status, nil) as String? ?? "error") (\(status))"
        }
    }

    private func query(_ id: UUID?) -> [CFString: Any] {
        var q: [CFString: Any] = [kSecClass: kSecClassGenericPassword, kSecAttrService: service]
        if let id { q[kSecAttrAccount] = id.uuidString }
        if let accessGroup { q[kSecAttrAccessGroup] = accessGroup }
        return q
    }

    /// nil when there is no item. Throws on anything else (e.g. device not yet
    /// unlocked), so callers never mistake "unreadable" for "empty".
    func read(_ id: UUID) throws -> ServerSecrets? {
        var q = query(id)
        q[kSecReturnData] = true
        var out: CFTypeRef?
        let status = SecItemCopyMatching(q as CFDictionary, &out)
        if status == errSecItemNotFound { return nil }
        guard status == errSecSuccess, let data = out as? Data else { throw KeychainError(status: status) }
        return try JSONDecoder().decode(ServerSecrets.self, from: data)
    }

    func write(_ secrets: ServerSecrets, for id: UUID) throws {
        let values: [CFString: Any] = [
            kSecValueData: try JSONEncoder().encode(secrets),
            // The extension reconnects while the phone is locked.
            kSecAttrAccessible: kSecAttrAccessibleAfterFirstUnlockThisDeviceOnly,
        ]
        var status = SecItemUpdate(query(id) as CFDictionary, values as CFDictionary)
        if status == errSecItemNotFound {
            status = SecItemAdd(query(id).merging(values) { $1 } as CFDictionary, nil)
        }
        guard status == errSecSuccess else { throw KeychainError(status: status) }
    }

    func delete(_ id: UUID) throws {
        let status = SecItemDelete(query(id) as CFDictionary)
        guard status == errSecSuccess || status == errSecItemNotFound else { throw KeychainError(status: status) }
    }

    func allIDs() throws -> Set<UUID> {
        var q = query(nil)
        q[kSecReturnAttributes] = true
        q[kSecMatchLimit] = kSecMatchLimitAll
        var out: CFTypeRef?
        let status = SecItemCopyMatching(q as CFDictionary, &out)
        if status == errSecItemNotFound { return [] }
        guard status == errSecSuccess, let items = out as? [[CFString: Any]] else { throw KeychainError(status: status) }
        return Set(items.compactMap { ($0[kSecAttrAccount] as? String).flatMap(UUID.init(uuidString:)) })
    }
}
