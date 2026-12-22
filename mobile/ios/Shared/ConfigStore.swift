import Foundation

/// Persists `AppState`: everything except secrets in a JSON file in the app
/// group, secrets in the Keychain. The app writes; the extension only reads.
struct ConfigStore: Sendable {
    var file: URL = AppGroup.stateFile
    var secrets = SecretStore()

    /// An absent file is a fresh install. An unreadable one throws, so a caller
    /// cannot overwrite a configuration it failed to load.
    func load() throws -> AppState {
        guard FileManager.default.fileExists(atPath: file.path) else { return AppState() }
        var state = try JSONDecoder().decode(AppState.self, from: Data(contentsOf: file))
        for p in state.profiles.indices {
            for s in state.profiles[p].servers.indices {
                if let found = try secrets.read(state.profiles[p].servers[s].id) {
                    state.profiles[p].servers[s].token = found.token
                    state.profiles[p].servers[s].noisePSK = found.noisePSK
                }
            }
        }
        return state
    }

    /// Secrets first, then the file, then stale Keychain items: a crash midway
    /// leaves at worst an unreferenced secret, never a server without one.
    func save(_ state: AppState) throws {
        var redacted = state
        var live = Set<UUID>()
        for p in redacted.profiles.indices {
            for s in redacted.profiles[p].servers.indices {
                let server = redacted.profiles[p].servers[s]
                live.insert(server.id)
                let wanted = ServerSecrets(token: server.token, noisePSK: server.noisePSK)
                if try secrets.read(server.id) != wanted { try secrets.write(wanted, for: server.id) }
                redacted.profiles[p].servers[s].token = ""
                redacted.profiles[p].servers[s].noisePSK = ""
            }
        }
        let encoder = JSONEncoder()
        encoder.outputFormatting = [.prettyPrinted, .sortedKeys]
        try encoder.encode(redacted).write(to: file, options: [.atomic, .completeFileProtectionUntilFirstUserAuthentication])
        for id in try secrets.allIDs().subtracting(live) { try secrets.delete(id) }
    }
}
