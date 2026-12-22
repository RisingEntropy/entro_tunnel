import XCTest
@testable import EntroTunnel

final class ModelsTests: XCTestCase {
    private func object(_ value: some Encodable) throws -> [String: Any] {
        try XCTUnwrap(JSONSerialization.jsonObject(with: JSONEncoder().encode(value)) as? [String: Any])
    }

    private func decode<T: Decodable>(_ json: String) throws -> T {
        try JSONDecoder().decode(T.self, from: Data(json.utf8))
    }

    /// What the core writes: no ids, and defaults left out.
    func testDecodesSparseCoreProfile() throws {
        let profile: Profile = try decode("""
        {"name":"lab","servers":[{"name":"a","host":"203.0.113.1","port":443,"transport":"quic","token":"t","noise_psk":"p"}]}
        """)
        XCTAssertNil(profile.selectedServer)
        let server = try XCTUnwrap(profile.servers.first)
        XCTAssertEqual(server.host, "203.0.113.1")
        XCTAssertEqual(server.port, 443)
        XCTAssertEqual(server.transport, .quic)
        XCTAssertEqual(server.noisePSK, "p")
        XCTAssertFalse(server.tlsSkipVerify)
        XCTAssertNil(server.serverName)
    }

    func testServerUsesCoreKeysAndOmitsAbsentServerName() throws {
        var server = ServerEntry(name: "a")
        server.noisePSK = "p"
        server.tlsSkipVerify = true
        let json = try object(server)
        XCTAssertEqual(json["noise_psk"] as? String, "p")
        XCTAssertEqual(json["tls_skip_verify"] as? Bool, true)
        XCTAssertEqual(json["transport"] as? String, "tcp")
        XCTAssertNil(json["server_name"])
        server.serverName = "sni.example"
        XCTAssertEqual(try object(server)["server_name"] as? String, "sni.example")
    }

    func testProfileRejectsPortOutOfRange() {
        XCTAssertThrowsError(try decode(#"{"name":"x","servers":[{"name":"a","host":"h","port":70000}]}"#) as Profile)
    }

    func testStateRoundTripKeepsEverything() throws {
        let state = Fixture.state
        XCTAssertEqual(try JSONDecoder().decode(AppState.self, from: JSONEncoder().encode(state)), state)
    }

    func testSettingsKeysAndDefaults() throws {
        let json = try object(Fixture.state.settings)
        XCTAssertEqual(json["mode"] as? String, "vpn")
        XCTAssertEqual(json["split_mode"] as? String, "whitelist")
        XCTAssertEqual(json["requested_ip"] as? String, "10.8.0.9")
        XCTAssertEqual(json["ipv6_killswitch"] as? Bool, false)
        XCTAssertEqual((json["routes"] as? [[String: Any]])?.first?["via"] as? String, "tunnel")
        XCTAssertEqual(try decode("{}") as ConnectionSettings, ConnectionSettings())
    }

    func testActiveServerFallsBackToFirst() {
        var profile = Fixture.state.profiles[0]
        XCTAssertEqual(profile.activeServer?.name, "b")
        profile.selectedServer = "renamed"
        XCTAssertEqual(profile.activeServer?.name, "a")
        profile.servers = []
        XCTAssertNil(profile.activeServer)
    }

    func testHopsNeedTwoExistingServers() {
        var profile = Fixture.state.profiles[0]
        profile.chain = ["b", "a"]
        XCTAssertEqual(profile.hops.map(\.name), ["b", "a"])
        profile.chain = ["b", "gone"]
        XCTAssertEqual(profile.hops, [])
    }

    func testStatusWithNullsAndPeers() throws {
        let status: TunnelStatus = try decode("""
        {"state":"reconnecting","assigned_ip":null,"assigned_ip6":null,"up_bytes":18446744073709551615,"down_bytes":2,
         "reconnects":3,"connected_secs":null,"peers":[{"ip":"10.8.0.3","name":"nas","ip6":null}],"unresolved_rules":["x.example"],"last_error":"timed out"}
        """)
        XCTAssertEqual(status.state, .reconnecting)
        XCTAssertNil(status.assignedIP)
        XCTAssertEqual(status.upBytes, .max)
        XCTAssertEqual(status.peers, [VPNPeer(ip: "10.8.0.3", name: "nas", ip6: nil)])
        XCTAssertEqual(status.unresolvedRules, ["x.example"])
        XCTAssertEqual(status.lastError, "timed out")
    }
}

enum Fixture {
    /// Fake secrets with a recognizable marker, so leaks can be searched for.
    static func server(_ name: String, host: String = "203.0.113.1") -> ServerEntry {
        var server = ServerEntry(name: name)
        server.host = host
        server.token = "FAKE-TOKEN-\(name)"
        server.noisePSK = "FAKE-PSK-\(name)"
        return server
    }

    static let state: AppState = {
        var profile = Profile(name: "lab", servers: [server("a"), server("b", host: "203.0.113.2")])
        profile.selectedServer = "b"
        profile.chain = ["a", "b"]
        profile.servers[1].transport = .ws
        profile.servers[1].tlsSkipVerify = true
        profile.servers[1].serverName = "sni.example"
        var state = AppState()
        state.profiles = [profile, Profile(name: "empty")]
        state.activeProfileID = profile.id
        state.settings.mode = .vpn
        state.settings.requestedIP = "10.8.0.9"
        state.settings.clientName = "phone"
        state.settings.joinVPN = true
        state.settings.routes = [RouteRule(target: "198.51.100.0/24", via: .tunnel)]
        state.settings.splitMode = .whitelist
        state.settings.ipv6Killswitch = false
        state.settings.onDemand = true
        return state
    }()
}
