import Foundation
import Network

/// Identifies the physical network that traffic currently leaves through.
struct NetworkFingerprint: Equatable, Sendable {
    /// The preferred physical interface, e.g. "en0".
    var interface: String
    var addresses4: Set<String> = []
    /// /64 prefixes: privacy addresses rotate within one network.
    var prefixes6: Set<String> = []
    var gateways4: Set<String> = []
    var gateways6: Set<String> = []

    private static let facets: [WritableKeyPath<Self, Set<String>>] =
        [\.addresses4, \.prefixes6, \.gateways4, \.gateways6]

    /// Moves to `next` and tells whether that is a different network.
    ///
    /// Networks come up in stages (IPv4 lease, then IPv6), so a facet that is
    /// missing on either side proves nothing. A missing one keeps its last known
    /// value, so that A -> no address yet -> B is still seen as A -> B.
    mutating func advance(to next: Self) -> Bool {
        let differs = interface != next.interface || Self.facets.contains { facet in
            let old = self[keyPath: facet], new = next[keyPath: facet]
            return !old.isEmpty && !new.isEmpty && old.isDisjoint(with: new)
        }
        if differs {
            self = next
        } else {
            for facet in Self.facets where !next[keyPath: facet].isEmpty {
                self[keyPath: facet] = next[keyPath: facet]
            }
        }
        return differs
    }
}

/// One observation of the network, and the rule that turns a sequence of them
/// into reports for the core.
struct PathTracker {
    struct Observation: Equatable, Sendable {
        var satisfied: Bool
        /// nil when offline, or when only virtual interfaces are listed.
        var network: NetworkFingerprint?
    }
    struct Report: Equatable, Sendable {
        var satisfied: Bool
        var changed: Bool
    }

    private var satisfied: Bool?
    private var network: NetworkFingerprint?

    /// nil when there is nothing new to say. The first observation is the
    /// baseline and never counts as a change.
    mutating func observe(_ next: Observation) -> Report? {
        var changed = false
        if next.satisfied, let current = next.network {
            changed = network?.advance(to: current) ?? false
            if network == nil { network = current }
        }
        defer { satisfied = next.satisfied }
        guard changed || satisfied != next.satisfied else { return nil }
        return Report(satisfied: next.satisfied, changed: changed)
    }
}

/// Reports changes of the physical network. Installing or changing the tunnel's
/// own settings also fires NWPathMonitor; those updates leave the fingerprint
/// alone and are swallowed.
final class PathWatcher {
    /// A handover arrives as a burst of updates; only the settled state counts.
    private static let settleTime = DispatchTimeInterval.milliseconds(300)

    private let monitor = NWPathMonitor()
    private let queue: DispatchQueue
    private let report: (PathTracker.Report) -> Void
    private var tracker = PathTracker()
    private var pending: DispatchWorkItem?

    /// `report` runs on `queue`, which must be serial.
    init(queue: DispatchQueue, report: @escaping (PathTracker.Report) -> Void) {
        self.queue = queue
        self.report = report
        monitor.pathUpdateHandler = { [weak self] path in self?.settle(path) }
        monitor.start(queue: queue)
    }

    deinit { monitor.cancel() }

    private func settle(_ path: NWPath) {
        pending?.cancel()
        let work = DispatchWorkItem { [weak self] in
            guard let self, let report = tracker.observe(Self.observe(path)) else { return }
            self.report(report)
        }
        pending = work
        queue.asyncAfter(deadline: .now() + Self.settleTime, execute: work)
    }

    private static func observe(_ path: NWPath) -> PathTracker.Observation {
        guard path.status != .unsatisfied else { return .init(satisfied: false) }
        // Ordered by preference; utun interfaces have the type .other.
        guard let physical = path.availableInterfaces.first(where: { $0.type != .other && $0.type != .loopback }) else {
            return .init(satisfied: true)
        }
        var network = NetworkFingerprint(interface: physical.name)
        for case .hostPort(let host, _) in path.gateways {
            switch host {
            case .ipv4(let address) where address.interface == nil || address.interface?.name == physical.name:
                network.gateways4.insert(hex(address.rawValue))
            case .ipv6(let address) where address.interface == nil || address.interface?.name == physical.name:
                network.gateways6.insert(hex(address.rawValue))
            default:
                break
            }
        }
        addAddresses(to: &network)
        return .init(satisfied: true, network: network)
    }

    private static func addAddresses(to network: inout NetworkFingerprint) {
        var list: UnsafeMutablePointer<ifaddrs>?
        guard getifaddrs(&list) == 0 else { return }
        defer { freeifaddrs(list) }
        var next = list
        while let entry = next?.pointee {
            next = entry.ifa_next
            guard let address = entry.ifa_addr, String(cString: entry.ifa_name) == network.interface else { continue }
            switch Int32(address.pointee.sa_family) {
            case AF_INET:
                var raw = address.withMemoryRebound(to: sockaddr_in.self, capacity: 1) { $0.pointee.sin_addr }
                network.addresses4.insert(hex(Data(bytes: &raw, count: 4)))
            case AF_INET6:
                var raw = address.withMemoryRebound(to: sockaddr_in6.self, capacity: 1) { $0.pointee.sin6_addr }
                let prefix = hex(Data(bytes: &raw, count: 8))
                if !prefix.hasPrefix("fe80") { network.prefixes6.insert(prefix) }
            default:
                break
            }
        }
    }

    private static func hex(_ bytes: Data) -> String {
        bytes.map { String(format: "%02x", $0) }.joined()
    }
}
