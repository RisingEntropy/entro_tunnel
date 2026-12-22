import EntroCore
import Foundation

struct CoreError: LocalizedError, Equatable {
    let message: String
    var errorDescription: String? { message }
}

/// Stateless entry points of the Rust core. `ping` and `probe` block.
enum Core {
    static func initLog(_ file: URL) { et_log_init(file.path, AppGroup.maxLogBytes) }

    enum Level: Int32 { case error, warn, info, debug }
    static func log(_ level: Level, _ message: String) { et_log(level.rawValue, message) }

    static func profile(fromLink link: String) throws -> Profile { try decode(et_profile_from_link(link)) }

    static func link(for profile: Profile) throws -> String {
        struct R: Decodable { let link: String }
        return try (decode(et_profile_to_link(coreJSON(profile))) as R).link
    }

    private struct Bundle: Codable { let profiles: [Profile] }
    static func profiles(fromTOML text: String) throws -> [Profile] {
        try (decode(et_profiles_from_toml(text)) as Bundle).profiles
    }
    static func toml(for profiles: [Profile]) throws -> String {
        struct R: Decodable { let toml: String }
        return try (decode(et_profiles_to_toml(coreJSON(Bundle(profiles: profiles)))) as R).toml
    }

    static func generatePSK() throws -> String {
        struct R: Decodable { let psk: String }
        return try (decode(et_generate_psk()) as R).psk
    }
    static func isValidPSK(_ psk: String) -> Bool { et_validate_psk(psk) }

    static func ping(_ server: ServerEntry, timeoutMS: UInt32 = 5000) throws -> Int {
        struct R: Decodable { let ms: Int }
        return try (decode(et_ping(coreJSON(server), timeoutMS)) as R).ms
    }

    struct Probe: Decodable, Equatable, Sendable {
        let ms: Int
        let assignedIP: String
        let assignedIP6: String?
        let hops: Int
        enum CodingKeys: String, CodingKey { case ms, hops, assignedIP = "assigned_ip", assignedIP6 = "assigned_ip6" }
    }
    /// Must not run while the same token has a live tunnel (see entrotunnel.h).
    static func probe(_ profile: Profile, _ settings: ConnectionSettings, timeoutMS: UInt32 = 15000) throws -> Probe {
        try decode(et_probe(coreJSON(profile), settingsJSON(settings, chain: profile.chain), timeoutMS))
    }

    static func coreJSON(_ value: some Encodable) throws -> String {
        String(decoding: try JSONEncoder().encode(value), as: UTF8.self)
    }

    /// The core expects the chain among the settings, not in the profile.
    static func settingsJSON(_ settings: ConnectionSettings, chain: [String]) throws -> String {
        struct WithChain: Encodable {
            let settings: ConnectionSettings
            let chain: [String]
            enum CodingKeys: CodingKey { case chain }
            func encode(to encoder: Encoder) throws {
                try settings.encode(to: encoder)
                var container = encoder.container(keyedBy: CodingKeys.self)
                try container.encode(chain, forKey: .chain)
            }
        }
        return try coreJSON(WithChain(settings: settings, chain: chain))
    }

    /// Takes ownership of a core string.
    static func take(_ raw: UnsafeMutablePointer<CChar>?) -> String {
        guard let raw else { return "" }
        defer { et_string_free(raw) }
        return String(cString: raw)
    }

    private struct Failure: Decodable { let error: String? }
    static func decode<T: Decodable>(_ raw: UnsafeMutablePointer<CChar>?) throws -> T {
        let data = Data(take(raw).utf8)
        if let message = (try? JSONDecoder().decode(Failure.self, from: data))?.error { throw CoreError(message: message) }
        return try JSONDecoder().decode(T.self, from: data)
    }
}

/// Swift owner of one `EtTunnel`.
final class CoreTunnel: @unchecked Sendable {
    enum Event: Equatable {
        case connected
        case reconnecting(reason: String)
        case config(NetworkConfig)
        case fatal(String)
    }

    /// Callbacks arrive on a core thread. Set before `connect`.
    private final class Handlers {
        let packets: ([Data], [NSNumber]) -> Void
        let event: (Event) -> Void
        init(packets: @escaping ([Data], [NSNumber]) -> Void, event: @escaping (Event) -> Void) {
            self.packets = packets
            self.event = event
        }
    }

    private let raw: OpaquePointer
    private let handlers: Handlers

    init(profile: Profile, settings: ConnectionSettings,
         onPackets: @escaping ([Data], [NSNumber]) -> Void,
         onEvent: @escaping (Event) -> Void) throws {
        handlers = Handlers(packets: onPackets, event: onEvent)
        var failure: UnsafeMutablePointer<CChar>?
        let made = et_tunnel_new(
            try Core.coreJSON(profile), try Core.settingsJSON(settings, chain: profile.chain),
            Unmanaged.passUnretained(handlers).toOpaque(),
            { ctx, packets, lengths, families, count in
                guard let ctx, let packets, let lengths, let families else { return }
                let handlers = Unmanaged<Handlers>.fromOpaque(ctx).takeUnretainedValue()
                // Core threads have no run loop, so drain autoreleased objects here.
                autoreleasepool {
                    var data: [Data] = [], protocols: [NSNumber] = []
                    data.reserveCapacity(count)
                    protocols.reserveCapacity(count)
                    for i in 0..<count {
                        guard let packet = packets[i] else { continue }
                        data.append(Data(bytes: packet, count: lengths[i]))
                        protocols.append(NSNumber(value: families[i]))
                    }
                    handlers.packets(data, protocols)
                }
            },
            { ctx, json in
                guard let ctx, let json else { return }
                let handlers = Unmanaged<Handlers>.fromOpaque(ctx).takeUnretainedValue()
                autoreleasepool {
                    if let event = CoreTunnel.parse(event: Data(String(cString: json).utf8)) { handlers.event(event) }
                }
            },
            &failure)
        guard let made else { throw CoreError(message: Core.take(failure)) }
        raw = made
    }

    /// Joins the core's threads; must not run on one of them (i.e. in a callback).
    deinit { et_tunnel_free(raw) }

    /// Blocks until connected, failed, stopped, or timed out.
    func connect(timeoutMS: UInt32) throws -> NetworkConfig { try Core.decode(et_tunnel_connect(raw, timeoutMS)) }
    func start() { et_tunnel_start(raw) }
    func stop() { et_tunnel_stop(raw) }
    func wake() { et_tunnel_wake(raw) }
    func pathUpdate(satisfied: Bool, changed: Bool) { et_tunnel_path_update(raw, satisfied, changed) }

    @discardableResult
    func send(_ packet: Data) -> Bool {
        packet.withUnsafeBytes { buffer in
            guard let base = buffer.bindMemory(to: UInt8.self).baseAddress else { return false }
            return et_tunnel_send(raw, base, buffer.count)
        }
    }

    /// The status exactly as the app expects it over IPC.
    func statusJSON() -> Data { Data(Core.take(et_tunnel_status(raw)).utf8) }

    static func parse(event data: Data) -> Event? {
        struct Wire: Decodable { let type: String; let state: String?; let reason: String?; let error: String?; let config: NetworkConfig? }
        guard let wire = try? JSONDecoder().decode(Wire.self, from: data) else { return nil }
        switch (wire.type, wire.state) {
        case ("state", "connected"): return .connected
        case ("state", "reconnecting"): return .reconnecting(reason: wire.reason ?? "")
        case ("config", _): return wire.config.map(Event.config)
        case ("fatal", _): return .fatal(wire.error ?? "")
        default: return nil
        }
    }
}
