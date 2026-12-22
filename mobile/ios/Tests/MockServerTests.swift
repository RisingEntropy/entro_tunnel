import Network
import XCTest
@testable import EntroTunnel

/// Runs the whole core against rust/examples/mock_server.rs, which reflects every
/// packet to its sender. Start it and pass on the profile it prints:
///
///     cargo run --example mock_server -- 18443 18444 18445
///     TEST_RUNNER_ET_MOCK_PROFILE='{"name":...}' xcodebuild test ...
final class MockServerTests: XCTestCase {
    private var profile: Profile!

    override func setUpWithError() throws {
        guard let json = ProcessInfo.processInfo.environment["ET_MOCK_PROFILE"], !json.isEmpty else {
            throw XCTSkip("ET_MOCK_PROFILE is not set")
        }
        profile = try JSONDecoder().decode(Profile.self, from: Data(json.utf8))
    }

    func testPacketsOverEveryTransport() throws {
        XCTAssertEqual(Set(profile.servers.map(\.transport)), Set(Transport.allCases))
        for server in profile.servers {
            try XCTContext.runActivity(named: server.transport.rawValue) { _ in
                profile.selectedServer = server.name
                let client = try Client(profile, ConnectionSettings())
                try client.connect()
                try client.exchange(packets: 200)
                try client.checkStatusAndStop()
            }
        }
    }

    func testPacketsThroughAChain() throws {
        let relays = profile.servers.filter { $0.transport != .quic }
        profile.chain = relays.map(\.name)
        XCTAssertEqual(profile.hops.count, 2)
        let client = try Client(profile, ConnectionSettings())
        try client.connect()
        try client.exchange(packets: 50)
        try client.checkStatusAndStop()
    }

    func testConfigForVPNMode() throws {
        var settings = ConnectionSettings()
        settings.mode = .vpn
        let config = try Client(profile, settings).connect()
        XCTAssertEqual(config.mode, .vpn)
        XCTAssertEqual(config.dns, [])
        XCTAssertEqual(config.included4.count, 1)
        XCTAssertNotEqual(config.included4.first?.prefixLen, 0)
    }

    func testPathChangeReconnects() throws {
        let client = try Client(profile, ConnectionSettings())
        try client.connect()
        try client.exchange(packets: 5)
        client.tunnel.pathUpdate(satisfied: true, changed: true)
        try client.waitForEvents { $0.contains(.connected) }
        // The first connection is not an event, and the same network parameters
        // must not make the host reconfigure the OS.
        let events = client.events
        XCTAssertEqual(events.count, 2)
        guard case .reconnecting = events.first else { return XCTFail("\(events)") }
        try client.exchange(packets: 5)
        XCTAssertEqual(try client.status().reconnects, 1)
    }

    func testWrongTokenIsRejected() throws {
        profile.servers = profile.servers.map { server in
            var server = server
            server.token = "FAKE-TOKEN"
            return server
        }
        let client = try Client(profile, ConnectionSettings())
        XCTAssertThrowsError(try client.connect()) { XCTAssertTrue($0 is CoreError, "\($0)") }
    }

    func testPingAndProbe() throws {
        for server in profile.servers {
            XCTAssertGreaterThanOrEqual(try Core.ping(server), 0)
            profile.selectedServer = server.name
            XCTAssertEqual(try Core.probe(profile, ConnectionSettings()).hops, 1)
        }
    }
}

/// Plays the part of the packet-tunnel provider.
private final class Client {
    private let state: State
    let tunnel: CoreTunnel
    private var config: NetworkConfig?

    /// Shared with the core's threads.
    private final class State: @unchecked Sendable {
        let condition = NSCondition()
        var packets: [Data] = []
        var families: Set<Int32> = []
        var events: [CoreTunnel.Event] = []

        func add(_ change: () -> Void) {
            condition.withLock {
                change()
                condition.broadcast()
            }
        }
    }

    init(_ profile: Profile, _ settings: ConnectionSettings) throws {
        let state = State()
        self.state = state
        tunnel = try CoreTunnel(profile: profile, settings: settings,
                                onPackets: { packets, families in
                                    state.add {
                                        state.packets += packets
                                        state.families.formUnion(families.map(\.int32Value))
                                    }
                                },
                                onEvent: { event in state.add { state.events.append(event) } })
    }

    var events: [CoreTunnel.Event] { state.condition.withLock { state.events } }

    @discardableResult
    func connect() throws -> NetworkConfig {
        let config = try tunnel.connect(timeoutMS: 10_000)
        XCTAssertEqual(config.remoteAddress, "127.0.0.1")
        XCTAssertNotNil(TunnelSettings.make(config).ipv4Settings)
        tunnel.start()
        self.config = config
        return config
    }

    /// Sends numbered packets and expects each back, unaltered, from its destination.
    func exchange(packets count: UInt16) throws {
        let own = try XCTUnwrap(config).ipv4.address
        let remote = "198.51.100.9"
        state.condition.withLock { state.packets = [] }
        for number in 0..<count {
            XCTAssertTrue(tunnel.send(try Self.packet(from: own, to: remote, number)))
        }
        try wait("\(count) packets") { state.packets.count >= Int(count) }
        let expected = try Set((0..<count).map { try Self.packet(from: remote, to: own, $0) })
        state.condition.withLock {
            XCTAssertEqual(Set(state.packets), expected)
            XCTAssertEqual(state.families, [AF_INET])
        }
    }

    func status() throws -> TunnelStatus { try JSONDecoder().decode(TunnelStatus.self, from: tunnel.statusJSON()) }

    func checkStatusAndStop() throws {
        let status = try status()
        XCTAssertEqual(status.state, .connected)
        XCTAssertEqual(status.assignedIP, config?.ipv4.address)
        XCTAssertGreaterThan(status.upBytes, 0)
        XCTAssertGreaterThan(status.downBytes, 0)
        XCTAssertNotNil(status.connectedSecs)
        tunnel.stop()
        XCTAssertEqual(try self.status().state, .stopped)
    }

    func waitForEvents(_ condition: ([CoreTunnel.Event]) -> Bool) throws {
        try wait("events") { condition(state.events) }
    }

    private func wait(_ what: String, until done: () -> Bool) throws {
        let deadline = Date(timeIntervalSinceNow: 10)
        try state.condition.withLock {
            while !done() {
                guard state.condition.wait(until: deadline) else {
                    throw CoreError(message: "timed out waiting for \(what); events: \(state.events), packets: \(state.packets.count)")
                }
            }
        }
    }

    /// IPv4 with an experimental protocol number, so that nothing interprets it.
    private static func packet(from source: String, to destination: String, _ number: UInt16) throws -> Data {
        let payload = Data(repeating: UInt8(truncatingIfNeeded: number), count: 1000)
        let length = UInt16(20 + payload.count)
        var packet = Data([0x45, 0, UInt8(length >> 8), UInt8(length & 0xff),
                           UInt8(number >> 8), UInt8(number & 0xff), 0, 0, 64, 253, 0, 0])
        for address in [source, destination] {
            packet += try XCTUnwrap(IPv4Address(address)).rawValue
        }
        return packet + payload
    }
}
