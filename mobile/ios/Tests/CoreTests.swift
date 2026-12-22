import XCTest
@testable import EntroTunnel

/// Through the real FFI, without a network.
final class CoreTests: XCTestCase {
    private var profile: Profile { Fixture.state.profiles[0] }

    /// Ids and the chain are local to the app and do not travel.
    private func portable(_ profiles: [Profile]) throws -> NSArray {
        func strip(_ value: Any) -> Any {
            if let array = value as? [Any] { return array.map(strip) }
            guard var object = value as? [String: Any] else { return value }
            object["id"] = nil
            object["chain"] = nil
            return object.mapValues(strip)
        }
        let json = try JSONSerialization.jsonObject(with: JSONEncoder().encode(profiles))
        return try XCTUnwrap(strip(json) as? NSArray)
    }

    func testLinkRoundTrip() throws {
        let link = try Core.link(for: profile)
        XCTAssertTrue(link.hasPrefix("entro://"))
        XCTAssertEqual(try portable([Core.profile(fromLink: link)]), try portable([profile]))
    }

    func testInvalidLinkThrows() {
        for link in ["", "entro://", "entro://%%%", "https://example.com"] {
            XCTAssertThrowsError(try Core.profile(fromLink: link)) { XCTAssertTrue($0 is CoreError, "\($0)") }
        }
    }

    func testTOMLRoundTrip() throws {
        let profiles = [profile, Profile(name: "second", servers: [Fixture.server("c")])]
        let toml = try Core.toml(for: profiles)
        XCTAssertTrue(toml.contains("[[profiles]]"))
        XCTAssertEqual(try portable(Core.profiles(fromTOML: toml)), try portable(profiles))
    }

    func testDesktopClientTOML() throws {
        let profiles = try Core.profiles(fromTOML: """
        name = "desk"
        mode = "global_proxy"
        [[servers]]
        name = "a"
        host = "203.0.113.1"
        port = 8443
        token = "FAKE-TOKEN"
        noise_psk = "FAKE-PSK"
        """)
        XCTAssertEqual(profiles.map(\.name), ["desk"])
        XCTAssertEqual(profiles.first?.servers.first?.token, "FAKE-TOKEN")
    }

    func testInvalidTOMLThrows() {
        XCTAssertThrowsError(try Core.profiles(fromTOML: "not toml")) { XCTAssertTrue($0 is CoreError, "\($0)") }
    }

    func testPSK() throws {
        let psk = try Core.generatePSK()
        XCTAssertEqual(Data(base64Encoded: psk)?.count, 32)
        XCTAssertTrue(Core.isValidPSK(psk))
        XCTAssertNotEqual(psk, try Core.generatePSK())
        XCTAssertFalse(Core.isValidPSK(""))
        XCTAssertFalse(Core.isValidPSK("FAKE-PSK"))
        XCTAssertFalse(Core.isValidPSK(Data(count: 31).base64EncodedString()))
    }

    func testEventParsing() throws {
        func parse(_ json: String) -> CoreTunnel.Event? { CoreTunnel.parse(event: Data(json.utf8)) }
        XCTAssertEqual(parse(#"{"type":"state","state":"connected"}"#), .connected)
        XCTAssertEqual(parse(#"{"type":"state","state":"reconnecting","reason":"timeout"}"#), .reconnecting(reason: "timeout"))
        XCTAssertEqual(parse(#"{"type":"state","state":"reconnecting"}"#), .reconnecting(reason: ""))
        XCTAssertEqual(parse(#"{"type":"fatal","error":"rejected"}"#), .fatal("rejected"))
        XCTAssertNil(parse(#"{"type":"state","state":"later"}"#))
        XCTAssertNil(parse(#"{"type":"config"}"#))
        XCTAssertNil(parse("nonsense"))
        let config = parse("""
        {"type":"config","config":{"mode":"vpn","remote_address":"203.0.113.1",
         "ipv4":{"address":"10.8.0.2","prefix_len":24,"netmask":"255.255.255.0"},"ipv6":{"address":"fd00::2","prefix_len":64},
         "ipv6_blocked":false,"mtu":1380,"dns":["8.8.8.8"],"included4":[],"excluded4":[],"included6":[],"excluded6":[]}}
        """)
        guard case .config(let value) = config else { return XCTFail("\(String(describing: config))") }
        XCTAssertEqual(value.ipv6, .init(address: "fd00::2", prefixLen: 64))
        XCTAssertEqual(value.dns, ["8.8.8.8"])
    }

    /// stopTunnel relies on this while a connect is still blocking its thread.
    func testStopEndsABlockingConnect() throws {
        let port = try silentServer()
        var silent = Fixture.server("silent", host: "127.0.0.1")
        silent.port = port
        silent.noisePSK = try Core.generatePSK()
        let tunnel = try CoreTunnel(profile: Profile(name: "p", servers: [silent]), settings: ConnectionSettings(),
                                    onPackets: { _, _ in }, onEvent: { _ in })
        let returned = expectation(description: "connect returned")
        DispatchQueue.global().async {
            do {
                _ = try tunnel.connect(timeoutMS: 60_000)
                XCTFail("connected to a silent server")
            } catch {
                XCTAssertTrue(error is CoreError, "\(error)")
            }
            returned.fulfill()
        }
        Thread.sleep(forTimeInterval: 0.3)
        tunnel.stop()
        wait(for: [returned], timeout: 5)
        let status = try JSONDecoder().decode(TunnelStatus.self, from: tunnel.statusJSON())
        XCTAssertEqual(status.state, .stopped)
        XCTAssertFalse(tunnel.send(Data()), "an empty packet is never sent")
    }

    /// Accepts connections in the kernel only, and never says anything.
    private func silentServer() throws -> UInt16 {
        let fd = socket(AF_INET, SOCK_STREAM, 0)
        addTeardownBlock { close(fd) }
        var address = sockaddr_in()
        address.sin_family = sa_family_t(AF_INET)
        address.sin_addr.s_addr = inet_addr("127.0.0.1")
        var length = socklen_t(MemoryLayout<sockaddr_in>.size)
        try withUnsafeMutablePointer(to: &address) { pointer in
            try pointer.withMemoryRebound(to: sockaddr.self, capacity: 1) {
                guard bind(fd, $0, length) == 0, listen(fd, 8) == 0, getsockname(fd, $0, &length) == 0 else {
                    throw POSIXError(POSIXErrorCode(rawValue: errno) ?? .EIO)
                }
            }
        }
        return UInt16(bigEndian: address.sin_port)
    }

    func testTunnelWithoutServersIsRejected() {
        XCTAssertThrowsError(try {
            let tunnel = try CoreTunnel(profile: Profile(name: "empty"), settings: ConnectionSettings(),
                                        onPackets: { _, _ in }, onEvent: { _ in })
            _ = try tunnel.connect(timeoutMS: 1000)
        }()) { XCTAssertTrue($0 is CoreError, "\($0)") }
    }
}
