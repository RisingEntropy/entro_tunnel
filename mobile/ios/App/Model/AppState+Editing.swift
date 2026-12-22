import Foundation

/// Edits that keep the references between profiles, servers and the chain
/// consistent. The core refers to servers by name, so names stay unique.
extension AppState {
    func uniqueProfileName(_ wanted: String) -> String {
        Self.unique(wanted, among: Set(profiles.map(\.name)))
    }

    static func unique(_ wanted: String, among taken: Set<String>) -> String {
        guard taken.contains(wanted) else { return wanted }
        var n = 2
        while taken.contains("\(wanted) \(n)") { n += 1 }
        return "\(wanted) \(n)"
    }

    mutating func add(_ profile: Profile) {
        var profile = profile
        profile.name = uniqueProfileName(profile.name)
        profiles.append(profile)
        if activeProfileID == nil { activeProfileID = profile.id }
    }

    mutating func renameProfile(_ id: UUID, to name: String) {
        guard let p = profiles.firstIndex(where: { $0.id == id }) else { return }
        profiles[p].name = name
    }

    mutating func deleteProfile(_ id: UUID) {
        let wasActive = activeProfile?.id == id
        profiles.removeAll { $0.id == id }
        if wasActive { activeProfileID = profiles.first?.id }
    }

    /// Adds the server, or replaces the one with the same id.
    mutating func saveServer(_ server: ServerEntry, in profileID: UUID) {
        guard let p = profiles.firstIndex(where: { $0.id == profileID }) else { return }
        guard let s = profiles[p].servers.firstIndex(where: { $0.id == server.id }) else {
            profiles[p].servers.append(server)
            if profiles[p].selectedServer == nil { profiles[p].selectedServer = server.name }
            return
        }
        let old = profiles[p].servers[s].name
        if old != server.name {
            profiles[p].chain = profiles[p].chain.map { $0 == old ? server.name : $0 }
            if profiles[p].selectedServer == old { profiles[p].selectedServer = server.name }
        }
        profiles[p].servers[s] = server
    }

    mutating func deleteServer(_ id: UUID, in profileID: UUID) {
        guard let p = profiles.firstIndex(where: { $0.id == profileID }),
              let s = profiles[p].servers.firstIndex(where: { $0.id == id }) else { return }
        let name = profiles[p].servers[s].name
        profiles[p].chain.removeAll { $0 == name }
        profiles[p].servers.remove(at: s)
        if profiles[p].selectedServer == name { profiles[p].selectedServer = profiles[p].servers.first?.name }
    }

    mutating func selectServer(_ id: UUID, in profileID: UUID) {
        guard let p = profiles.firstIndex(where: { $0.id == profileID }),
              let server = profiles[p].servers.first(where: { $0.id == id }) else { return }
        profiles[p].selectedServer = server.name
    }

    mutating func editChain(_ change: (inout [String]) -> Void) {
        guard let p = profiles.firstIndex(where: { $0.id == activeProfile?.id }) else { return }
        change(&profiles[p].chain)
    }
}

/// What a connection made from this state would use.
extension AppState {
    var hops: [ServerEntry] { activeProfile?.hops ?? [] }

    /// The servers dialed, in order. VPN mode joins a LAN, so of a chain it only
    /// uses the first hop.
    var route: [ServerEntry] {
        let hops = hops
        if hops.isEmpty { return activeProfile?.activeServer.map { [$0] } ?? [] }
        return settings.mode == .vpn ? [hops[0]] : hops
    }

    var routeDescription: String { route.map(\.name).joined(separator: " → ") }

    /// Why connecting cannot work yet, or nil.
    var connectionProblem: String? {
        guard let profile = activeProfile else { return String(localized: "Create or import a profile to begin.") }
        guard !profile.servers.isEmpty else { return String(localized: "This profile has no servers. Add one in Profiles.") }
        for server in route {
            if let problem = Validation.problem(with: server) { return "\(server.name): \(problem)" }
        }
        return Validation.chainProblem(route)
    }

    /// The part of the state a running tunnel was built from; if it changes, the
    /// tunnel has to reconnect to follow.
    var connectionInputs: ConnectionInputs {
        var settings = settings
        settings.onDemand = false
        if settings.mode == .vpn {
            settings.routes = []
            settings.splitMode = .blacklist
            settings.joinVPN = false
        }
        let servers = route.map { server in
            var server = server
            server.name = ""
            return server
        }
        return ConnectionInputs(servers: servers, settings: settings)
    }
}

struct ConnectionInputs: Equatable {
    let servers: [ServerEntry]
    let settings: ConnectionSettings
}
