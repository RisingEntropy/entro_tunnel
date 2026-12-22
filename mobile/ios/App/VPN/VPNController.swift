import Foundation
import NetworkExtension
import Observation

/// Owns the app's single VPN configuration and mirrors its state for the UI.
@MainActor @Observable
final class VPNController {
    enum Phase: Equatable {
        case unavailable(String), disconnected, connecting, connected, reconnecting, disconnecting
    }

    /// Bytes per second.
    struct RateSample: Identifiable, Equatable {
        let id: Int
        let up: Double
        let down: Double
    }

    private(set) var phase: Phase
    private(set) var status: TunnelStatus?
    private(set) var lastError: String?
    private(set) var connectedDate: Date?
    private(set) var samples: [RateSample] = []

    /// A start the user asked for that the system does not reflect yet.
    private enum Start { case installing, requested }

    @ObservationIgnored private var manager: NETunnelProviderManager?
    @ObservationIgnored private var start: Start?
    /// True from our own stop until the tunnel is down: that is not an error.
    @ObservationIgnored private var isStopping = false
    @ObservationIgnored private var wasActive = false
    @ObservationIgnored private var isForeground = true
    @ObservationIgnored private var poller: Task<Void, Never>?
    @ObservationIgnored private var meter = RateMeter()
    @ObservationIgnored private var nextSampleID = 0

    private static let maxSamples = 60

    init() {
        if let reason = Self.unavailableReason {
            phase = .unavailable(reason)
            return
        }
        phase = .disconnected
        let center = NotificationCenter.default
        center.addObserver(self, selector: #selector(statusDidChange), name: .NEVPNStatusDidChange, object: nil)
        center.addObserver(self, selector: #selector(configurationDidChange), name: .NEVPNConfigurationChange, object: nil)
    }

    private static var unavailableReason: String? {
        #if targetEnvironment(simulator)
        return String(localized: "The iOS Simulator cannot run VPN tunnels. Use a real device to connect.")
        #else
        return AppGroup.isAvailable ? nil
            : String(localized: "This build is not signed for its app group, so the VPN extension cannot read your servers.")
        #endif
    }

    private var isAvailable: Bool {
        if case .unavailable = phase { return false }
        return true
    }

    // MARK: Commands

    func load() async {
        guard isAvailable else { return }
        do {
            let managers = try await NETunnelProviderManager.loadAllFromPreferences()
            // connect() started meanwhile; it adopts its own, newer result.
            guard start == nil else { return }
            manager = Self.preferred(managers)
            // Leftovers of interrupted installs; only one can be active anyway.
            for extra in managers where extra !== manager { try? await extra.removeFromPreferences() }
        } catch {
            lastError = Self.describe(error)
        }
        refresh()
    }

    /// Ignored while a tunnel is already up or coming up.
    func connect(settings: ConnectionSettings, serverDescription: String) async {
        guard isAvailable, start == nil else { return }
        if phase == .disconnecting { await waitUntilDown() }
        guard phase == .disconnected, start == nil else { return }
        lastError = nil
        start = .installing
        refresh()
        do {
            let manager = try await install(settings, serverDescription)
            self.manager = manager
            guard start == .installing else {
                // Cancelled during the permission prompt. With on-demand saved,
                // iOS would connect regardless.
                try await setOnDemand(false, on: manager)
                manager.connection.stopVPNTunnel()
                refresh()
                return
            }
            start = .requested
            isStopping = false
            try manager.connection.startVPNTunnel(options: [startedByAppKey: true as NSNumber])
        } catch {
            start = nil
            lastError = Self.describe(error)
        }
        refresh()
    }

    /// Returns once the tunnel is down, so that a connect may follow directly.
    func disconnect() async {
        guard isAvailable else { return }
        let requested = start == .requested
        start = nil
        if let manager {
            isStopping = requested || Self.isActive(manager.connection.status)
            do {
                try await setOnDemand(false, on: manager)
            } catch {
                lastError = Self.describe(error)
            }
            manager.connection.stopVPNTunnel()
        }
        refresh()
        await waitUntilDown()
        // Nothing left to stop: what comes up later was not stopped by us.
        if !Self.isActive(manager?.connection.status ?? .invalid) { isStopping = false }
    }

    /// Enabling on-demand makes iOS connect at once. While disconnected the
    /// setting therefore waits for the next connect.
    func apply(settings: ConnectionSettings) async {
        guard isAvailable, let manager else { return }
        let wanted = settings.onDemand && (manager.isOnDemandEnabled || Self.isActive(manager.connection.status))
        do {
            try await setOnDemand(wanted, on: manager)
        } catch {
            lastError = Self.describe(error)
        }
    }

    func setForeground(_ active: Bool) {
        guard isAvailable else { return }
        isForeground = active
        refresh()
    }

    func clearError() { lastError = nil }

    // MARK: Configuration

    private static func preferred(_ managers: [NETunnelProviderManager]) -> NETunnelProviderManager? {
        func rank(_ m: NETunnelProviderManager) -> Int {
            let ours = (m.protocolConfiguration as? NETunnelProviderProtocol)?
                .providerBundleIdentifier == AppGroup.extensionBundleID
            return (isActive(m.connection.status) ? 4 : 0) + (ours ? 2 : 0) + (m.isEnabled ? 1 : 0)
        }
        return managers.max { rank($0) < rank($1) }
    }

    /// Creates or repairs the configuration. The first time, iOS asks the user.
    private func install(_ settings: ConnectionSettings, _ serverDescription: String) async throws -> NETunnelProviderManager {
        // Load again: the user may have removed the configuration in Settings.
        let manager = Self.preferred(try await NETunnelProviderManager.loadAllFromPreferences()) ?? NETunnelProviderManager()
        try await save(manager) {
            let tunnel = NETunnelProviderProtocol()
            tunnel.providerBundleIdentifier = AppGroup.extensionBundleID
            tunnel.serverAddress = serverDescription.isEmpty ? "EntroTunnel" : serverDescription
            tunnel.disconnectOnSleep = false
            $0.protocolConfiguration = tunnel
            $0.localizedDescription = "EntroTunnel"
            $0.isEnabled = true
            Self.setOnDemand(settings.onDemand, in: $0)
        }
        // A configuration that was just created cannot be started before it is loaded.
        try await manager.loadFromPreferences()
        return manager
    }

    private static func setOnDemand(_ enabled: Bool, in manager: NETunnelProviderManager) {
        let always = NEOnDemandRuleConnect()
        always.interfaceTypeMatch = .any
        manager.onDemandRules = [always]
        manager.isOnDemandEnabled = enabled
    }

    private func setOnDemand(_ enabled: Bool, on manager: NETunnelProviderManager) async throws {
        try await manager.loadFromPreferences()
        guard manager.isOnDemandEnabled != enabled else { return }
        try await save(manager) { Self.setOnDemand(enabled, in: $0) }
    }

    /// Saving fails as "stale" when Settings changed the configuration after we
    /// loaded it; then load it and make the change again.
    private func save(_ manager: NETunnelProviderManager, _ change: (NETunnelProviderManager) -> Void) async throws {
        change(manager)
        do {
            try await manager.saveToPreferences()
        } catch let error as NEVPNError where error.code == .configurationStale {
            try await manager.loadFromPreferences()
            change(manager)
            try await manager.saveToPreferences()
        }
    }

    // MARK: State

    @objc private nonisolated func statusDidChange() {
        Task { @MainActor in
            // The first status after startVPNTunnel is the system's answer to it.
            if self.start == .requested {
                self.start = nil
                self.wasActive = true
                self.beginSession()
            }
            self.refresh()
        }
    }

    /// Settings can disable, change or remove the configuration at any time.
    @objc private nonisolated func configurationDidChange() {
        Task { @MainActor in
            // connect() is changing it right now and adopts the result itself.
            if self.start == nil { await self.load() }
        }
    }

    private static func isActive(_ status: NEVPNStatus) -> Bool {
        switch status {
        case .connecting, .connected, .reasserting, .disconnecting: true
        default: false
        }
    }

    private func refresh() {
        let system = manager?.connection.status ?? .invalid
        let active = Self.isActive(system)

        let current: Phase = switch system {
        // The system reports our own stop only a moment later.
        case _ where active && isStopping: .disconnecting
        case .connecting: .connecting
        case .connected: .connected
        case .reasserting: .reconnecting
        case .disconnecting: .disconnecting
        default: start == nil ? .disconnected : .connecting
        }
        if phase != current {
            phase = current
            if current == .connected { lastError = nil }
        }

        let date = active ? manager?.connection.connectedDate : nil
        if connectedDate != date { connectedDate = date }

        if active, !wasActive { beginSession() }
        if !active, wasActive { endSession() }
        wasActive = active
        updatePolling()
    }

    private func beginSession() {
        samples = []
        meter = RateMeter()
    }

    private func endSession() {
        status = nil
        let expected = isStopping
        isStopping = false
        guard !expected, let connection = manager?.connection else { return }
        connection.fetchLastDisconnectError { [weak self] error in
            guard let error else { return }
            let message = Self.describe(error)
            Task { @MainActor in self?.lastError = message }
        }
    }

    /// Asks the system, as status notifications can come late.
    private func waitUntilDown() async {
        for _ in 0..<100 {
            refresh()
            guard phase == .disconnecting else { return }
            try? await Task.sleep(for: .milliseconds(100))
        }
        isStopping = false
        refresh()
        lastError = String(localized: "The tunnel did not stop in time. Try again.")
    }

    private nonisolated static func describe(_ error: Error) -> String {
        guard let vpn = error as? NEVPNError else { return error.localizedDescription }
        return switch vpn.code {
        case .configurationReadWriteFailed:
            String(localized: "iOS did not allow the VPN configuration. Connect again and choose “Allow”.")
        case .configurationDisabled:
            String(localized: "The VPN configuration is turned off. Select EntroTunnel in Settings > VPN.")
        default:
            vpn.localizedDescription
        }
    }

    // MARK: Statistics

    private func updatePolling() {
        guard isForeground, phase == .connected || phase == .reconnecting else {
            poller?.cancel()
            poller = nil
            return
        }
        guard poller == nil else { return }
        poller = Task { [weak self] in
            while !Task.isCancelled {
                self?.requestStatus()
                try? await Task.sleep(for: .seconds(1))
            }
        }
    }

    /// The reply is not awaited: it never comes if the extension dies meanwhile.
    private func requestStatus() {
        guard let session = manager?.connection as? NETunnelProviderSession else { return }
        // Throws only when the tunnel is not running, which the status shows.
        try? session.sendProviderMessage(Data(ProviderMessage.status.rawValue.utf8)) { [weak self] reply in
            guard let reply, let status = try? JSONDecoder().decode(TunnelStatus.self, from: reply) else { return }
            Task { @MainActor in self?.record(status) }
        }
    }

    private func record(_ new: TunnelStatus) {
        // A reply can arrive after the poll that asked for it was stopped.
        guard poller != nil else { return }
        if status != new { status = new }
        switch meter.measure(up: new.upBytes, down: new.downBytes, at: .now) {
        case .skipped:
            break
        case .restarted:
            samples = []
        case .rate(let up, let down):
            samples.append(RateSample(id: nextSampleID, up: up, down: down))
            nextSampleID += 1
            if samples.count > Self.maxSamples { samples.removeFirst(samples.count - Self.maxSamples) }
        }
    }
}

/// Turns the core's running byte counters into rates.
struct RateMeter {
    enum Reading: Equatable {
        /// No earlier reading to compare with, or not a sensible time after it.
        case skipped
        /// The counters went backwards: another tunnel session.
        case restarted
        case rate(up: Double, down: Double)
    }

    /// Replies that piled up arrive together; a long gap is time in the background.
    private static let usableInterval = 0.2...5.0

    private var last: (up: UInt64, down: UInt64, time: ContinuousClock.Instant)?

    mutating func measure(up: UInt64, down: UInt64, at time: ContinuousClock.Instant) -> Reading {
        let current = (up, down, time)
        guard let last else {
            self.last = current
            return .skipped
        }
        guard up >= last.up, down >= last.down else {
            self.last = current
            return .restarted
        }
        let seconds = (time - last.time) / .seconds(1)
        guard seconds >= Self.usableInterval.lowerBound else { return .skipped }
        self.last = current
        guard seconds <= Self.usableInterval.upperBound else { return .skipped }
        return .rate(up: Double(up - last.up) / seconds, down: Double(down - last.down) / seconds)
    }
}
