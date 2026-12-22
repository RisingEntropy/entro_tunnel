import SwiftUI

extension Double {
    /// Binary units, like the desktop client.
    var byteText: String {
        Int64(Swift.max(0, self)).formatted(.byteCount(style: .memory, spellsOutZero: false))
    }
    var rateText: String { String(localized: "\(byteText)/s") }
}

extension Transport {
    var label: LocalizedStringKey {
        switch self {
        case .tcp: "TCP + Noise"
        case .ws: "WebSocket (WSS)"
        case .quic: "QUIC"
        }
    }
    var shortLabel: String {
        switch self {
        case .tcp: "TCP"
        case .ws: "WSS"
        case .quic: "QUIC"
        }
    }
}

extension TunnelMode {
    var label: LocalizedStringKey {
        switch self {
        case .globalProxy: "Global"
        case .vpn: "VPN"
        }
    }
    var hint: LocalizedStringKey {
        switch self {
        case .globalProxy: "All traffic of this device goes through the server, except where your rules say otherwise."
        case .vpn: "Reach other devices connected to the same server by their virtual IP. Internet traffic is not affected."
        }
    }
}

extension RouteVia {
    var label: LocalizedStringKey {
        switch self {
        case .direct: "Direct"
        case .tunnel: "Tunnel"
        }
    }
}

extension ServerEntry {
    var endpoint: String { host.contains(":") ? "[\(host)]:\(port)" : "\(host):\(port)" }
}
