import Foundation
import Observation

enum Latency: Equatable, Sendable {
    case testing
    case ms(Int)
    case failed
}

@MainActor @Observable
final class LatencyModel {
    /// Results belong to an endpoint: editing the server invalidates them.
    private struct Endpoint: Hashable {
        let id: UUID, host: String, port: UInt16, transport: Transport
        init(_ s: ServerEntry) { (id, host, port, transport) = (s.id, s.host, s.port, s.transport) }
    }

    private var results: [Endpoint: Latency] = [:]

    subscript(server: ServerEntry) -> Latency? { results[Endpoint(server)] }

    func isTesting(_ servers: [ServerEntry]) -> Bool { servers.contains { self[$0] == .testing } }

    func test(_ servers: [ServerEntry]) async {
        let idle = servers.filter { self[$0] != .testing }
        for server in idle { results[Endpoint(server)] = .testing }
        await withTaskGroup(of: (ServerEntry, Latency).self) { group in
            for server in idle {
                group.addTask {
                    do {
                        return (server, .ms(try await offMain { try Core.ping(server) }))
                    } catch {
                        Core.log(.warn, "latency test of \(server.name) failed: \(error.localizedDescription)")
                        return (server, .failed)
                    }
                }
            }
            for await (server, latency) in group { results[Endpoint(server)] = latency }
        }
    }
}
