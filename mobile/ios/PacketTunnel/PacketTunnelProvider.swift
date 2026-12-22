import NetworkExtension
import Security

/// Runs the Rust core inside the packet-tunnel extension.
///
/// The system, the core and the path monitor all call in from threads of their
/// own. Every piece of state lives on `queue`, which also is where the tunnel is
/// released: freeing it joins the core's threads, so that must not happen in one
/// of the core's callbacks.
final class PacketTunnelProvider: NEPacketTunnelProvider {
    /// Leaves room inside the 60 s that iOS allows for a start.
    private static let connectTimeoutMS: UInt32 = 30_000
    /// With on-demand, iOS answers a failed start with the next one. Failing no
    /// sooner than this, still inside the 60 s, spares battery and server.
    private static let slowFailure: TimeInterval = 45

    private let queue = DispatchQueue(label: "entrotunnel.lifecycle", qos: .userInitiated)
    private let uplink = DispatchQueue(label: "entrotunnel.uplink", qos: .userInitiated)

    private var tunnel: CoreTunnel?
    /// Tells events of the current tunnel from late ones of a previous one.
    private var session = 0
    private var pathWatcher: PathWatcher?
    private var startCompletion: ((Error?) -> Void)?
    /// When a start that iOS will repeat may fail at the earliest.
    private var failNotBefore: DispatchTime?
    private var applied: NetworkConfig?
    private var isApplying = false
    private var nextConfig: NetworkConfig?

    // MARK: Entry points from the system

    override func startTunnel(options: [String: NSObject]?, completionHandler: @escaping (Error?) -> Void) {
        Core.initLog(AppGroup.tunnelLog)
        queue.async {
            self.tearDown()
            self.startCompletion = completionHandler
            // Until the settings are read, assume that on-demand is on.
            self.failNotBefore = options?[startedByAppKey] == nil ? .now() + Self.slowFailure : nil
            do {
                try self.begin()
            } catch {
                self.fail(Self.describe(error))
            }
        }
    }

    override func stopTunnel(with reason: NEProviderStopReason, completionHandler: @escaping () -> Void) {
        queue.async {
            Core.log(.info, "stopping (reason \(reason.rawValue))")
            self.tearDown()
            completionHandler()
        }
    }

    override func handleAppMessage(_ messageData: Data, completionHandler: ((Data?) -> Void)?) {
        queue.async {
            switch ProviderMessage(rawValue: String(decoding: messageData, as: UTF8.self)) {
            case .status: completionHandler?(self.tunnel?.statusJSON())
            case nil: completionHandler?(nil)
            }
        }
    }

    override func wake() {
        queue.async { self.tunnel?.wake() }
    }

    // MARK: Lifecycle (on `queue`)

    private func begin() throws {
        // The system can start the extension without the app, so everything
        // comes from the shared store and nothing from `options`.
        let state = try ConfigStore().load()
        if !state.settings.onDemand { failNotBefore = nil }
        guard let profile = state.activeProfile, let server = profile.activeServer else {
            throw CoreError(message: String(localized: "No server is configured. Open EntroTunnel and add one."))
        }
        let hops = profile.hops
        // VPN mode ends at the first hop of a chain.
        let used = hops.isEmpty ? [server] : state.settings.mode == .vpn ? [hops[0]] : hops
        // Secrets stay on the device that created them, so a restored backup has none.
        if let bare = used.first(where: { $0.token.isEmpty }) {
            throw CoreError(message: String(localized: "The token of “\(bare.name)” is missing. Open EntroTunnel and enter it again."))
        }

        let flow = packetFlow
        let tunnel = try CoreTunnel(
            profile: profile, settings: state.settings,
            onPackets: { packets, protocols in flow.writePackets(packets, withProtocols: protocols) },
            onEvent: { [weak self, queue, session] event in queue.async { self?.handle(event, session) } })
        self.tunnel = tunnel
        pathWatcher = PathWatcher(queue: queue) { [weak self] report in
            guard let tunnel = self?.tunnel else { return }
            Core.log(.info, "network path: satisfied=\(report.satisfied) changed=\(report.changed)")
            tunnel.pathUpdate(satisfied: report.satisfied, changed: report.changed)
        }

        DispatchQueue.global(qos: .userInitiated).async {
            let result = Result { try tunnel.connect(timeoutMS: Self.connectTimeoutMS) }
            self.queue.async { self.didConnect(tunnel, result) }
        }
    }

    private func didConnect(_ tunnel: CoreTunnel, _ result: Result<NetworkConfig, Error>) {
        guard self.tunnel === tunnel else { return }
        switch result {
        case .failure(let error): fail(Self.describe(error))
        case .success(let config): apply(config)
        }
    }

    private func handle(_ event: CoreTunnel.Event, _ session: Int) {
        guard session == self.session else { return }
        switch event {
        case .connected:
            reasserting = false
        case .reconnecting(let reason):
            Core.log(.info, "reconnecting: \(reason)")
            reasserting = true
        case .config(let config):
            apply(config)
        case .fatal(let message):
            fail(message)
        }
    }

    /// One setTunnelNetworkSettings at a time; of the configurations that arrive
    /// meanwhile only the newest matters.
    private func apply(_ config: NetworkConfig) {
        guard !isApplying else {
            nextConfig = config
            return
        }
        guard config != applied, let tunnel else { return }
        isApplying = true
        setTunnelNetworkSettings(TunnelSettings.make(config)) { error in
            self.queue.async {
                guard self.tunnel === tunnel else { return }
                self.isApplying = false
                if let error { return self.fail(Self.describe(error)) }
                self.applied = config
                if self.startCompletion != nil { self.didStart(tunnel) }
                if let next = self.nextConfig {
                    self.nextConfig = nil
                    self.apply(next)
                }
            }
        }
    }

    private func didStart(_ tunnel: CoreTunnel) {
        tunnel.start()
        readPackets(into: tunnel)
        finishStart(nil)
    }

    private func finishStart(_ error: Error?) {
        let completion = startCompletion
        startCompletion = nil
        completion?(error)
    }

    /// Ends the session with an error the app can show.
    private func fail(_ message: String) {
        Core.log(.error, message)
        let text = message.isEmpty ? String(localized: "The tunnel stopped unexpectedly.") : message
        // A plain NSError: only its userInfo survives the trip to the app.
        let error = NSError(domain: "EntroTunnel", code: 1, userInfo: [NSLocalizedDescriptionKey: text])
        guard let completion = startCompletion else {
            tearDown()
            return cancelTunnelWithError(error)
        }
        startCompletion = nil // so that tearDown does not answer it
        tearDown()
        guard let time = failNotBefore, time > .now() else { return completion(error) }
        startCompletion = completion
        // A stop in the meantime tears down again, which answers at once.
        queue.asyncAfter(deadline: time) { [session] in
            if session == self.session { self.finishStart(error) }
        }
    }

    private func tearDown() {
        pathWatcher = nil
        // Also ends a connect that is still blocking its thread.
        tunnel?.stop()
        tunnel = nil
        session += 1
        applied = nil
        isApplying = false
        nextConfig = nil
        finishStart(NEVPNError(.connectionFailed))
    }

    // MARK: Uplink

    /// The pending read holds the tunnel weakly, so that it cannot keep a
    /// stopped tunnel alive. Going through a queue keeps the stack flat even if
    /// the flow answers synchronously.
    private func readPackets(into tunnel: CoreTunnel) {
        uplink.async { [weak self, weak tunnel] in
            self?.packetFlow.readPackets { packets, _ in
                guard let self, let tunnel else { return }
                autoreleasepool {
                    for packet in packets { tunnel.send(packet) }
                }
                self.readPackets(into: tunnel)
            }
        }
    }

    // MARK: Errors

    private static func describe(_ error: Error) -> String {
        let locked = (error as? SecretStore.KeychainError)?.status == errSecInteractionNotAllowed
            || (error as? CocoaError)?.code == .fileReadNoPermission
        return locked
            ? String(localized: "Unlock this device once after restarting it, then connect again.")
            : error.localizedDescription
    }
}
