import Foundation
import Observation

/// Work that blocks its thread (core network calls, file reads) must stay off
/// both the main thread and Swift's small cooperative pool.
func offMain<T: Sendable>(_ work: @escaping @Sendable () throws -> T) async throws -> T {
    try await withCheckedThrowingContinuation { continuation in
        DispatchQueue.global(qos: .userInitiated).async { continuation.resume(with: Result(catching: work)) }
    }
}

enum AppTab: Hashable { case home, profiles, rules, logs, settings }

enum ProbeState: Equatable {
    case idle, running
    case success(Core.Probe)
    case failure(String)
}

/// Profiles read from an opened link, waiting for the user's decision.
struct PendingImport {
    let outcome: Result<[Profile], Error>
}

@MainActor @Observable
final class AppModel {
    private(set) var state = AppState()
    /// Set while the stored configuration is unreadable. Nothing is saved then,
    /// so the data on disk survives.
    private(set) var loadError: String?
    var saveError: String?
    private(set) var needsReconnect = UserDefaults.standard.bool(forKey: "needsReconnect") {
        didSet { UserDefaults.standard.set(needsReconnect, forKey: "needsReconnect") }
    }
    private(set) var probe = ProbeState.idle
    var pendingImport: PendingImport?
    /// Number of nested presentations able to show `pendingImport`; the topmost does.
    var modalDepth = 0
    var tab = AppTab.home

    let vpn = VPNController()
    let latency = LatencyModel()
    private let store = ConfigStore()

    init() { load() }

    func load() {
        do {
            state = try store.load()
            loadError = nil
        } catch {
            loadError = error.localizedDescription
            Core.log(.error, "configuration unreadable: \(error)")
        }
    }

    /// Discards an unreadable configuration. Only ever on explicit request.
    func eraseConfiguration() {
        do {
            try store.save(AppState())
            load()
        } catch {
            saveError = error.localizedDescription
        }
    }

    // MARK: Editing

    /// Applies `change` and persists it. Throws, with the state unchanged, if it
    /// cannot be saved.
    func update(_ change: (inout AppState) -> Void) throws {
        if let loadError { throw CoreError(message: loadError) }
        var next = state
        change(&next)
        guard next != state else { return }
        let inputsChanged = next.connectionInputs != state.connectionInputs
        let onDemandChanged = next.settings.onDemand != state.settings.onDemand
        do {
            try store.save(next)
        } catch {
            Core.log(.error, "saving the configuration failed: \(error)")
            // A failure midway may have written part of it: show what is stored.
            if let stored = try? store.load() { state = stored }
            throw error
        }
        state = next
        if inputsChanged {
            if tunnelIsActive { needsReconnect = true }
            if probe != .running { probe = .idle }
        }
        if onDemandChanged {
            let settings = next.settings
            Task { await vpn.apply(settings: settings) }
        }
    }

    /// `update` for controls without an error display of their own.
    func commit(_ change: (inout AppState) -> Void) {
        do { try update(change) } catch { saveError = error.localizedDescription }
    }

    // MARK: Tunnel

    var tunnelIsActive: Bool {
        switch vpn.phase {
        case .connecting, .connected, .reconnecting, .disconnecting: true
        case .unavailable, .disconnected: false
        }
    }

    func toggleConnection() async {
        if tunnelIsActive {
            await vpn.disconnect()
        } else {
            await connect()
        }
    }

    func phaseChanged() {
        if !tunnelIsActive { needsReconnect = false }
        if tunnelIsActive && probe != .running { probe = .idle }
    }

    func reconnect() async {
        await vpn.disconnect()
        guard vpn.phase == .disconnected else { return }
        await connect()
    }

    private func connect() async {
        // The new tunnel reads the current configuration.
        needsReconnect = false
        await vpn.connect(settings: state.settings, serverDescription: state.routeDescription)
    }

    func runProbe() async {
        guard let profile = state.activeProfile, !tunnelIsActive, probe != .running else { return }
        probe = .running
        let settings = state.settings
        do {
            let result = try await offMain { try Core.probe(profile, settings) }
            probe = .success(result)
            Core.log(.info, "connection test: \(result.ms) ms, \(result.hops) hop(s)")
        } catch {
            probe = .failure(error.localizedDescription)
            Core.log(.warn, "connection test failed: \(error.localizedDescription)")
        }
    }

    // MARK: Import

    func open(_ url: URL) {
        let text = url.absoluteString.removingPercentEncoding ?? url.absoluteString
        pendingImport = PendingImport(outcome: Result { try ProfileImporter.parse(text) })
    }

    func importProfiles(_ profiles: [Profile]) throws {
        try update { state in profiles.forEach { state.add($0) } }
        Core.log(.info, "imported \(profiles.count) profile(s)")
        tab = .profiles
    }
}
