import Foundation

// Swift mirrors of the serde types in core/client-core/src/config.rs. The JSON
// keys are the contract with the Rust core; do not rename them.

enum Transport: String, Codable, CaseIterable, Identifiable, Sendable {
    case tcp, ws, quic
    var id: String { rawValue }
}

/// The modes offered on iOS. Proxy modes are intentionally absent (see README).
enum TunnelMode: String, Codable, CaseIterable, Identifiable, Sendable {
    case globalProxy = "global_proxy"
    case vpn
    var id: String { rawValue }
}

enum SplitMode: String, Codable, CaseIterable, Identifiable, Sendable {
    case blacklist, whitelist
    var id: String { rawValue }
}

enum RouteVia: String, Codable, CaseIterable, Identifiable, Sendable {
    case direct, tunnel
    var id: String { rawValue }
}

struct ServerEntry: Codable, Identifiable, Hashable, Sendable {
    /// Local identity; also the Keychain account for this server's secrets.
    var id = UUID()
    var name = ""
    var host = ""
    var port: UInt16 = 8443
    var transport: Transport = .tcp
    var token = ""
    var noisePSK = ""
    var tlsSkipVerify = false
    /// TLS SNI override. Not shown on desktop either; preserved on import.
    var serverName: String?

    enum CodingKeys: String, CodingKey {
        case id, name, host, port, transport, token
        case noisePSK = "noise_psk"
        case tlsSkipVerify = "tls_skip_verify"
        case serverName = "server_name"
    }

    init(name: String = "") { self.name = name }

    init(from decoder: Decoder) throws {
        let c = try decoder.container(keyedBy: CodingKeys.self)
        id = try c.decodeIfPresent(UUID.self, forKey: .id) ?? UUID()
        name = try c.decode(String.self, forKey: .name)
        host = try c.decode(String.self, forKey: .host)
        port = try c.decode(UInt16.self, forKey: .port)
        transport = try c.decodeIfPresent(Transport.self, forKey: .transport) ?? .tcp
        token = try c.decodeIfPresent(String.self, forKey: .token) ?? ""
        noisePSK = try c.decodeIfPresent(String.self, forKey: .noisePSK) ?? ""
        tlsSkipVerify = try c.decodeIfPresent(Bool.self, forKey: .tlsSkipVerify) ?? false
        serverName = try c.decodeIfPresent(String.self, forKey: .serverName)
    }
}

struct Profile: Codable, Identifiable, Hashable, Sendable {
    var id = UUID()
    var name = ""
    var selectedServer: String?
    var servers: [ServerEntry] = []
    /// Ordered server names; fewer than two means a direct connection. For the core
    /// this is a connection setting, see `Core.settingsJSON`.
    var chain: [String] = []

    enum CodingKeys: String, CodingKey {
        case id, name, servers, chain
        case selectedServer = "selected_server"
    }

    init(name: String = "", servers: [ServerEntry] = []) {
        self.name = name
        self.servers = servers
    }

    init(from decoder: Decoder) throws {
        let c = try decoder.container(keyedBy: CodingKeys.self)
        id = try c.decodeIfPresent(UUID.self, forKey: .id) ?? UUID()
        name = try c.decode(String.self, forKey: .name)
        selectedServer = try c.decodeIfPresent(String.self, forKey: .selectedServer)
        servers = try c.decodeIfPresent([ServerEntry].self, forKey: .servers) ?? []
        chain = try c.decodeIfPresent([String].self, forKey: .chain) ?? []
    }

    /// Same rule as the core: the selected server, else the first.
    var activeServer: ServerEntry? {
        servers.first { $0.name == selectedServer } ?? servers.first
    }

    /// The servers of the chain, or [] when there are too few to be one.
    var hops: [ServerEntry] {
        let hops = chain.compactMap { name in servers.first { $0.name == name } }
        return hops.count >= 2 ? hops : []
    }
}

struct RouteRule: Codable, Identifiable, Hashable, Sendable {
    var id = UUID()
    /// Domain, IP or CIDR.
    var target = ""
    var via: RouteVia = .direct

    enum CodingKeys: String, CodingKey { case id, target, via }

    init(target: String = "", via: RouteVia = .direct) {
        self.target = target
        self.via = via
    }

    init(from decoder: Decoder) throws {
        let c = try decoder.container(keyedBy: CodingKeys.self)
        id = try c.decodeIfPresent(UUID.self, forKey: .id) ?? UUID()
        target = try c.decode(String.self, forKey: .target)
        via = try c.decode(RouteVia.self, forKey: .via)
    }
}

struct ConnectionSettings: Codable, Hashable, Sendable {
    var mode: TunnelMode = .globalProxy
    var requestedIP: String?
    var clientName: String?
    var joinVPN = false
    var routes: [RouteRule] = []
    var splitMode: SplitMode = .blacklist
    var ipv6Killswitch = true
    /// iOS only: let the system bring the tunnel back whenever it drops.
    var onDemand = false

    enum CodingKeys: String, CodingKey {
        case mode, routes
        case requestedIP = "requested_ip"
        case clientName = "client_name"
        case joinVPN = "join_vpn"
        case splitMode = "split_mode"
        case ipv6Killswitch = "ipv6_killswitch"
        case onDemand = "on_demand"
    }

    init() {}

    init(from decoder: Decoder) throws {
        let c = try decoder.container(keyedBy: CodingKeys.self)
        mode = try c.decodeIfPresent(TunnelMode.self, forKey: .mode) ?? .globalProxy
        requestedIP = try c.decodeIfPresent(String.self, forKey: .requestedIP)
        clientName = try c.decodeIfPresent(String.self, forKey: .clientName)
        joinVPN = try c.decodeIfPresent(Bool.self, forKey: .joinVPN) ?? false
        routes = try c.decodeIfPresent([RouteRule].self, forKey: .routes) ?? []
        splitMode = try c.decodeIfPresent(SplitMode.self, forKey: .splitMode) ?? .blacklist
        ipv6Killswitch = try c.decodeIfPresent(Bool.self, forKey: .ipv6Killswitch) ?? true
        onDemand = try c.decodeIfPresent(Bool.self, forKey: .onDemand) ?? false
    }
}

/// Everything the user configured. Persisted by `ConfigStore`.
struct AppState: Codable, Hashable, Sendable {
    var profiles: [Profile] = []
    var activeProfileID: UUID?
    var settings = ConnectionSettings()

    var activeProfile: Profile? {
        profiles.first { $0.id == activeProfileID } ?? profiles.first
    }
}

/// Result of et_tunnel_connect; what the OS must be told about the tunnel.
struct NetworkConfig: Decodable, Equatable, Sendable {
    struct Route4: Decodable, Equatable, Sendable {
        var address: String
        var prefixLen: Int
        var netmask: String
        enum CodingKeys: String, CodingKey { case address, netmask, prefixLen = "prefix_len" }
    }
    struct Route6: Decodable, Equatable, Sendable {
        var address: String
        var prefixLen: Int
        enum CodingKeys: String, CodingKey { case address, prefixLen = "prefix_len" }
    }
    var mode: TunnelMode
    var remoteAddress: String
    var ipv4: Route4
    var ipv6: Route6?
    var ipv6Blocked: Bool
    var mtu: Int
    var dns: [String]
    var included4: [Route4]
    var excluded4: [Route4]
    var included6: [Route6]
    var excluded6: [Route6]
    enum CodingKeys: String, CodingKey {
        case mode, ipv4, ipv6, mtu, dns, included4, excluded4, included6, excluded6
        case remoteAddress = "remote_address"
        case ipv6Blocked = "ipv6_blocked"
    }
}

struct VPNPeer: Codable, Identifiable, Hashable, Sendable {
    var ip: String
    var name: String
    var ip6: String?
    var id: String { ip }
}

/// et_tunnel_status, relayed to the app through sendProviderMessage.
struct TunnelStatus: Codable, Equatable, Sendable {
    enum State: String, Codable, Sendable { case idle, connecting, connected, reconnecting, stopped }
    var state: State
    var assignedIP: String?
    var assignedIP6: String?
    var upBytes: UInt64
    var downBytes: UInt64
    var reconnects: Int
    var connectedSecs: Int?
    var peers: [VPNPeer]
    /// Domains of rules that have no effect yet because they did not resolve.
    var unresolvedRules: [String]
    var lastError: String?
    enum CodingKeys: String, CodingKey {
        case state, reconnects, peers
        case assignedIP = "assigned_ip"
        case assignedIP6 = "assigned_ip6"
        case upBytes = "up_bytes"
        case downBytes = "down_bytes"
        case connectedSecs = "connected_secs"
        case unresolvedRules = "unresolved_rules"
        case lastError = "last_error"
    }
}

/// App -> extension messages (the raw value is the whole payload).
enum ProviderMessage: String { case status }

/// Start option that only the app passes; absent when iOS starts the tunnel.
let startedByAppKey = "startedByApp"
