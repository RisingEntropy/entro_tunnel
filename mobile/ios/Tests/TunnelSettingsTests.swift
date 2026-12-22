import NetworkExtension
import XCTest
@testable import EntroTunnel

final class TunnelSettingsTests: XCTestCase {
    private let all4 = NetworkConfig.Route4(address: "0.0.0.0", prefixLen: 0, netmask: "0.0.0.0")
    private let all6 = NetworkConfig.Route6(address: "::", prefixLen: 0)

    private func config(ipv6: NetworkConfig.Route6? = nil, dns: [String] = [],
                        included4: [NetworkConfig.Route4] = [], excluded4: [NetworkConfig.Route4] = [],
                        included6: [NetworkConfig.Route6] = [], excluded6: [NetworkConfig.Route6] = []) -> NetworkConfig {
        NetworkConfig(mode: .globalProxy, remoteAddress: "203.0.113.1",
                      ipv4: .init(address: "10.8.0.2", prefixLen: 24, netmask: "255.255.255.0"),
                      ipv6: ipv6, ipv6Blocked: false, mtu: 1380, dns: dns,
                      included4: included4, excluded4: excluded4, included6: included6, excluded6: excluded6)
    }

    func testFullTunnelIPv4Only() throws {
        let settings = TunnelSettings.make(config(dns: ["8.8.8.8", "1.1.1.1"], included4: [all4]))
        XCTAssertEqual(settings.tunnelRemoteAddress, "203.0.113.1")
        XCTAssertEqual(settings.mtu, 1380)
        let ipv4 = try XCTUnwrap(settings.ipv4Settings)
        XCTAssertEqual(ipv4.addresses, ["10.8.0.2"])
        XCTAssertEqual(ipv4.subnetMasks, ["255.255.255.0"])
        XCTAssertEqual(ipv4.includedRoutes, [.default()])
        XCTAssertEqual(ipv4.excludedRoutes, [])
        XCTAssertNil(settings.ipv6Settings)
        XCTAssertEqual(settings.dnsSettings?.servers, ["8.8.8.8", "1.1.1.1"])
        XCTAssertEqual(settings.dnsSettings?.matchDomains, [""])
    }

    func testFullTunnelDualStack() throws {
        let settings = TunnelSettings.make(config(ipv6: .init(address: "fd00::2", prefixLen: 64),
                                                  included4: [all4], included6: [all6],
                                                  excluded6: [.init(address: "2001:db8:1::", prefixLen: 48)]))
        let ipv6 = try XCTUnwrap(settings.ipv6Settings)
        XCTAssertEqual(ipv6.addresses, ["fd00::2"])
        XCTAssertEqual(ipv6.networkPrefixLengths, [64])
        XCTAssertEqual(ipv6.includedRoutes, [.default()])
        XCTAssertEqual(ipv6.excludedRoutes?.first?.destinationAddress, "2001:db8:1::")
        XCTAssertEqual(ipv6.excludedRoutes?.first?.destinationNetworkPrefixLength, 48)
    }

    func testBlockedIPv6IsStillCaptured() throws {
        var blocked = config(ipv6: .init(address: "fd00::1", prefixLen: 128), included4: [all4], included6: [all6])
        blocked.ipv6Blocked = true
        let ipv6 = try XCTUnwrap(TunnelSettings.make(blocked).ipv6Settings)
        XCTAssertEqual(ipv6.includedRoutes, [.default()])
        XCTAssertEqual(ipv6.networkPrefixLengths, [120], "longer interface prefixes are ignored by iOS")
    }

    func testSplitTunnelRoutes() throws {
        let subnet = NetworkConfig.Route4(address: "10.8.0.0", prefixLen: 24, netmask: "255.255.255.0")
        let host = NetworkConfig.Route4(address: "198.51.100.7", prefixLen: 32, netmask: "255.255.255.255")
        let settings = TunnelSettings.make(config(included4: [subnet, host], excluded4: [host]))
        let ipv4 = try XCTUnwrap(settings.ipv4Settings)
        XCTAssertEqual(ipv4.includedRoutes?.map(\.destinationAddress), ["10.8.0.0", "198.51.100.7"])
        XCTAssertEqual(ipv4.includedRoutes?.map(\.destinationSubnetMask), ["255.255.255.0", "255.255.255.255"])
        XCTAssertEqual(ipv4.excludedRoutes?.map(\.destinationAddress), ["198.51.100.7"])
        XCTAssertNil(settings.dnsSettings, "an empty list must leave the system DNS alone")
    }

    func testDecodesTheCoreConfig() throws {
        let json = """
        {"mode":"vpn","remote_address":"203.0.113.1","ipv4":{"address":"10.8.0.2","prefix_len":24,"netmask":"255.255.255.0"},
         "ipv6":null,"ipv6_blocked":false,"mtu":1380,"dns":[],
         "included4":[{"address":"10.8.0.0","prefix_len":24,"netmask":"255.255.255.0"}],"excluded4":[],"included6":[],"excluded6":[]}
        """
        let config = try JSONDecoder().decode(NetworkConfig.self, from: Data(json.utf8))
        XCTAssertEqual(config.mode, .vpn)
        XCTAssertNil(TunnelSettings.make(config).ipv6Settings)
        XCTAssertEqual(TunnelSettings.make(config).ipv4Settings?.includedRoutes?.first?.destinationAddress, "10.8.0.0")
    }
}
